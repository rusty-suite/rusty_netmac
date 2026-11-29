# Changelog

Toutes les modifications notables de ce projet sont documentées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte le [Versionnage sémantique](https://semver.org/lang/fr/) :
`MAJEUR.MINEUR.CORRECTIF`, tags Git `vX.Y.Z` identiques à la version de `Cargo.toml`.

## [Non publié]

### Ajouté
- Icônes par type d'appareil (routeur, switch, CPL, ordinateur, téléphone, imprimante, NAS, caméra, TV, objet connecté, répéteur…) sur le schéma et dans les exports PNG, PDF et SVG (police Phosphor intégrée).
- Nouveaux types déduits du fabricant (registre OUI) : switch, adaptateur CPL ; type « répéteur Wi-Fi » prêt pour la déduction de topologie.
- Réglage « Détecter le système d'exploitation » (désactivé par défaut) : un ping par appareil (TTL), noms mDNS et NetBIOS ; colonne « Système » dans la liste. Rien d'intrusif, pas de balayage agressif.
- Schéma interactif : il occupe toute la place disponible et s'ajuste au redimensionnement ou au plein écran ; glisser le fond pour déplacer la vue, molette pour zoomer, glisser un cadre pour le déplacer (boutons « Ajuster à la fenêtre » et « Réinitialiser les positions »).
- Quatre modes d'affichage au choix, mémorisés : arbre, regroupements (par sous-réseau, fabricant ou type d'appareil), radial, grille. Les exports PNG, PDF, SVG et Markdown suivent le mode choisi et les cadres déplacés.
- Choix du réseau à analyser (page Carte) : connexion principale automatique, carte réseau au choix (nom, adresse/préfixe, type câble / Wi-Fi / virtuelle) ou plage saisie (CIDR ou début-fin, avec validation ; avertissement au-delà d'un /22, refus au-delà d'un /20). Le balayage n'utilise que la cible choisie ; le choix est enregistré dans les réglages.

### Corrigé
- Logo : le README affiche maintenant l'icône de l'application ; l'icône de fenêtre illisible est journalisée au lieu d'être silencieusement vide (test ajouté). Icône exe et PNG vérifiés conformes à la charte.

## [0.2.0] - 2026-11-29

### Ajouté
- Fenêtre Paramètres (rouage) avec le réglage « Rechercher les mises à jour », enregistré et respecté au démarrage.

### Modifié
- Nouvelle icône de l'application (fenêtre, exécutable Windows, SVG source dans `assets/img/logo-app.svg`).
- Kit rusty_kit passé en v0.4.0.

### Corrigé
- Après une mise à jour, la nouvelle version se relance correctement (rusty_kit v0.4.0).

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
