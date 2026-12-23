# Formats pris en charge

> **Avertissement** : les structures d’export SentinelOne varient selon la version de la console, l’API et le type d’export. Aucun format propriétaire n’est supposé. Les correspondances ci-dessous sont **heuristiques par nom de champ** et doivent être vérifiées sur vos exports réels ; l’association manuelle (vue Importation) prime toujours et est signalée « Qualification manuelle ». Les champs non reconnus restent consultables dans l’onglet « Données brutes ».

## Détection

| Étape | Règle |
|---|---|
| Encodage | BOM UTF-8 / UTF-16 LE / UTF-16 BE ; sinon UTF-8 strict ; à défaut Windows-1252 avec avertissement. Octet nul → contenu binaire refusé. |
| Type | Extension `.json`/`.ndjson`, ou `.txt`/`.log` commençant par `{`/`[` → JSON ; `.csv`/`.tsv` ou séparateur détecté → CSV ; sinon texte libre. |
| JSON | Tableau, enveloppe `{ "data": [...] }`, objet unique, ou NDJSON (une ligne invalide est ignorée et signalée). |
| CSV | RFC 4180 : séparateur `,` `;` TAB `|` (comptage hors guillemets sur 20 lignes), guillemets doublés, champs multilignes, CRLF/LF ; en-têtes vides nommés `colonne_n`, doublons suffixés. |

## Classification

| Type | Critère |
|---|---|
| `threats-json` | clés `threatInfo`, `threatId` ou `threatName` dans le premier enregistrement |
| `indicators-json` | nom de fichier contenant « indicator », ou clés `description` + (`category` ou `tactics`) |
| `kill-report-csv` | nom de fichier contenant « kill » |
| `quarantine-report-csv` | nom de fichier contenant « quarantin » |
| `threats-csv` | en-têtes contenant threat/menace/classification/confidence/detection |
| `generic-json` / `generic-csv` | autres structures : traitées avec les mêmes alias |
| `text` | lignes conservées ; utilisées uniquement pour l’extraction d’IOC (non rattachés) |

## Rattachements

- Enregistrements partageant un **Threat ID** → un seul incident (valeurs divergentes signalées).
- Lignes **Kill/Quarantine** → incident de même Threat ID, sinon même hash + même poste ; à défaut incident distinct marqué incomplet. Action lue dans la colonne `Action` (observé) ou déduite du type de rapport (déduit).
- **Indicateurs** → par Threat ID présent dans le fichier ou association manuelle (vue Importation) ; à défaut, rattachement automatique **déduit** si un seul incident existe ou si les processus observés (`observables[].value`) désignent un seul incident ; en cas d’égalité, rien n’est rattaché.
- **Format « indicators » récent** (`type`, `message`, `severity`, `eventTime`, `attacks[].tactic/technique`, `observables[]`, `eventSearchParams.filter`) : description = `type`, techniques MITRE observées, UUID d’agent extrait du filtre.
- **Rapports Kill/Quarantine réels** : préambule « Clé: valeur » dans une première cellule multiligne → appliqué à chaque ligne ; classification extraite du nom `…_report_for_<menace>_<classification>_<HH_MM>_<Mon_JJ_AAAA>.csv` ; `Timestamp (UTC)` = horodatage de l’action.
- **Valeurs déduites en l’absence de source** : sévérité = plus élevée des indicateurs ; horodatage = premier indicateur ou première action ; utilisateur = profil d’un chemin `\Users\<profil>\` ; poste = UUID de l’agent. Toujours marquées « Déduit ».
- **Processus** en tableau (`processes[]`, `children[]`, …) : éléments portant un `pid` ; liens parent/enfant uniquement par PPID correspondant à un PID **unique** de l’incident.
- Tableaux `mitigationStatus[]` / `mitigation*[]` : `action`, `status`, `mitigationStartedAt`.

## Champs canoniques et alias (comparaison sans casse ni séparateurs)

| Champ | Alias (ordre de priorité) |
|---|---|
| threatId | threatInfo.threatId, threatId, threat_id, id |
| incidentId | incidentId |
| storylineId | threatInfo.storyline, storyline, storylineId, srcProcStorylineId |
| detectionName | threatInfo.threatName, threatName, Threat Details, threat, detectionName, name, alertName, ruleName |
| severity | severity, threatSeverity, riskLevel |
| classification | threatInfo.classification, classification |
| confidence | threatInfo.confidenceLevel, confidenceLevel, confidence |
| detectedAt | threatInfo.identifiedAt, threatInfo.createdAt, identifiedAt, Identifying Time, Reported Time, detectedAt, createdAt, timestamp, time, date, eventTime |
| user | threatInfo.processUser, agentDetectionInfo.agentLastLoggedInUserName, processUser, userName, user, loggedInUser |
| endpoint | agentRealtimeInfo.agentComputerName, agentDetectionInfo.agentComputerName, agentComputerName, computerName, Endpoint, endpointName, hostname, host, device |
| os | agentOsName, agentOsType, osName, os |
| ip | agentDetectionInfo.agentIpV4, agentIpV4, externalIp, agentIp, ipAddress, localIp, ip (+ tout champ *ipv4/ipv6/inet* contenant une IP valide) |
| processName | threatInfo.originatorProcess, processName, originatorProcess, process, image, srcProcName, tgtProcName |
| processPath / pid / ppid / commandLine | processPath, imagePath… / pid, processId… / ppid, parentPid… / commandLine, cmdLine, Command Line… |
| parentName / parentPath / parentCommandLine | parentProcessName… |
| md5 / sha1 / sha256 | threatInfo.md5/sha1/sha256, md5, sha1, hash, contentHash, sha256 — **reclassés selon la longueur hexadécimale** |
| signed / publisher | threatInfo.isValidCertificate, signed, signatureStatus… / publisherName, publisher, signer |
| filePath | threatInfo.filePath, filePath, path, fileFullName, file, quarantinedPath, fileName |
| status / mitigationStatus / analystVerdict | incidentStatus, status / mitigationStatus / analystVerdict, verdict |
| action / actionAt | action, mitigationAction / mitigationStartedAt, actionTime, killedAt, quarantinedAt |
| url / domain / remoteIp | url / domain, dnsRequest / remoteIp, dstIp |

Seuls les champs **hors tableaux** sont utilisés pour ces alias (les tableaux sont traités par les règles de rattachement ci-dessus).

## Horodatages

ISO 8601 (avec ou sans fuseau, fractions jusqu’à 9 chiffres), `JJ/MM/AAAA HH:mm[:ss]` (ou `MM/JJ` selon paramètre), `Mon D, YYYY, h:mm[:ss] AM/PM`, epoch secondes/millisecondes. Bornes 1990–2100. Sans fuseau → décalage configuré, information marquée « déduite ».

## Dossier d’investigation (`sia-case/1`)

JSON : `schema`, `appVersion`, `engineVersion`, `sessionId`, `exportedAt`, `files[]` (métadonnées + SHA-256), `records[]` (données brutes), `triage{}`, `mapping{}`, `indicatorLinks{}`, `validatedMitre[]`. Chiffré : enveloppe `{format:"SIA-ENC1", kdf:"PBKDF2-SHA256", iterations, cipher:"AES-256-GCM", salt, iv, data}` (Base64).
