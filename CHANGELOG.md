# Changelog

Toutes les modifications notables de ce projet sont documentées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte le [Versionnage sémantique](https://semver.org/lang/fr/) :
`MAJEUR.MINEUR.CORRECTIF`, tags Git `vX.Y.Z` identiques à la version de `Cargo.toml`.

## [Non publié]

## [0.1.0] - 2026-11-28

### Ajouté
- Première version : analyse du réseau local sans droits administrateur (réveil ARP
  par UDP, ports courants), table des voisins, fabricants du registre IEEE intégré,
  noms DNS inverses.
- Types d'appareils déduits (routeur, ordinateur, téléphone, imprimante, NAS, caméra,
  TV / audio, objet connecté, point d'accès / switch), toujours marqués « probables »
  sauf la passerelle et cet ordinateur.
- Carte : Internet, passerelle, équipements réseau, Wi-Fi probable, raccordement
  indéterminé (switchs non administrables), liens probables en pointillés.
- Exports PNG, PDF, SVG, Markdown (tableau + schéma Mermaid) et JSON.
- Interface Rusty Suite (rusty_kit v0.3.1), 7 langues, mise à jour intégrée vérifiée
  (SHA-256) avec retour arrière, instance unique, programme portable.
