# Rapports et exports

Tous les documents sont produits **localement** depuis un modèle neutre (`reporting/model.ts`) à partir des seules données importées et des qualifications saisies : aucun texte fictif, aucun chiffre inventé, aucune conclusion automatique. Une information absente est écrite « Information indisponible ».

## Rapports

| Rapport | Contenu |
|---|---|
| Investigation technique | Par incident : identification, contexte, informations techniques (processus, fichiers, réseau), chronologie, arbre de processus (texte), analyse comportementale (indicateurs source + règles locales), IOC, corrélations, MITRE (origine, validation), mitigation, impact, éléments restant à vérifier, conclusion, sources (fichiers + SHA-256 + enregistrements, extrait des données brutes en niveau « complet ») |
| Synthèse managériale | Volumes, sévérité, impact métier qualifié, état de traitement, incidents prioritaires (critique/élevée non clos), actions, risques résiduels (non déduits automatiquement), prochaines étapes |
| Récurrence | Groupes (détection ou hash sur ≥ 2 jours), applications, postes, utilisateurs, fréquence, évolution, impacts cumulés, justification |
| Périodique | Quotidien / hebdomadaire / mensuel / période personnalisée : volumes, graphiques, liste des incidents |
| Ticket Jira | Wiki Jira copiable : titre, contexte, description, éléments techniques, impact, actions, prochaines étapes |
| Mise à jour Jira | Entrées du journal de qualification postérieures à une date donnée |
| Communication collaborateur | Demande d’information professionnelle, sans action demandée sur le poste |
| Synthèse responsable infrastructure | 5 lignes factuelles |

## Personnalisation

Titre, auteur, date, référence de dossier, classification, période (préréglages 24 h / 7 j / 30 j), incidents inclus, sections, niveau de détail, données personnelles (exclues par défaut → pseudonymisation complète), preuves techniques, graphiques, IOC, masquages (utilisateurs, postes, IP, chemins de profils), commentaire. **Aperçu** avec titres et paragraphes modifiables avant export.

## Formats

| Format | Implémentation | Validation effectuée |
|---|---|---|
| PDF 1.4 | `formats/pdf.ts` — Helvetica/Courier standard, WinAnsi, A4, pagination « Page n / N », en-tête/pied, tableaux paginés avec en-tête répété, graphiques vectoriels | `pdfinfo`, `pdftotext` (accents, pagination), absence de `/JavaScript /JS /Launch /URI /OpenAction /EmbeddedFile`, rendu visuel contrôlé |
| DOCX | `formats/docx.ts` — styles Titre 1-3, tableaux à bordures, en-tête, pied avec champs PAGE/NUMPAGES | python-docx, conversion LibreOffice, CRC, absence de macro et de relation externe |
| XLSX | `formats/xlsx.ts` — 6 feuilles, en-têtes figés, filtres, cellules texte `inlineStr` | openpyxl (aucune cellule formule), conversion LibreOffice, CRC |
| CSV | UTF-8 BOM, `;`, neutralisation des formules | tests |
| JSON | valeurs exactes (preuves) | tests |
| HTML | autonome, imprimable, CSP `default-src 'none'`, sans script, SVG inline pour les graphiques | tests |
| Markdown / TXT | échappement Markdown | tests |
| PNG / SVG | arbre de processus ; SVG nettoyé | E2E |

Impression navigateur : bouton « Imprimer » (feuille de style d’impression limitée à l’aperçu).

## Limites

- PDF : caractères hors Windows-1252 (ex. idéogrammes, emoji) remplacés par « ? » (polices standard non embarquées).
- DOCX : graphiques rendus sous forme de tableau de répartition (pas d’image).
- CSV : la neutralisation modifie la valeur affichée ; utiliser JSON pour la preuve exacte.
- Exemples générés à partir des données synthétiques : `docs/examples/`.
