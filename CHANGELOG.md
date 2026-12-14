# Changelog

Toutes les modifications notables de ce projet sont documentées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte le [Versionnage sémantique](https://semver.org/lang/fr/) :
`MAJEUR.MINEUR.CORRECTIF`, tags Git `vX.Y.Z` identiques à la version de `Cargo.toml`.

## [Non publié]

## [0.5.2] - 2026-12-14

### Modifié
- Windows : plus aucun outil système lancé (`arp`, `netsh`, `ping`, `tracert`, `net session`, PowerShell). Voisins IPv4/IPv6, échos ICMP, suivi de route et bail DHCP sont lus par l'API IP Helper ; ces lancements faisaient réagir les antivirus et leurs sorties changeaient avec la langue de Windows.
- Droits administrateur : test et relance par le kit (jeton du processus, fenêtre UAC native).
- Kit Rusty Suite v0.26.0.

## [0.5.1] - 2026-12-04

### Modifié
- Kit Rusty Suite v0.14.0 : la mise à jour automatique sous Linux installe le paquet .deb publié (le binaire brut n'est plus publié).

### Corrigé
- Linux : le logo du programme s'affiche dans le dock et la barre des tâches (identifiant d'application = lanceur du paquet .deb).
- Compilation Linux de la version optimisée : une fonction réservée aux tests produisait un avertissement « code mort » dont l'affichage faisait planter le compilateur (rustc 1.94.1).

## [0.5.0] - 2026-12-04

### Ajouté
- Écoute passive : **STP / RSTP / MSTP / PVST+** (commutateurs repérés même sans adresse IP, distance estimée jusqu'à la racine), **MNDP** (MikroTik), **EDP** (Extreme Networks) et **ARP** (couples IP ↔ MAC annoncés).
- **Lecture SNMP v2c des commutateurs administrables** (facultative, désactivée par défaut, communauté réglable) : nom, description et table d'adresses MAC ; chaque appareil est placé derrière le commutateur et le port où il est appris.
- Schéma : en-têtes « probables » pour ce que le réseau ne montre pas : **switch non administrable** derrière un port partagé par plusieurs appareils, appareils **derrière un même CPL** ou un même équipement (même latence supplémentaire), même sans adresse IP pour ce boîtier.
- Infos réseau et export Markdown : **analyse croisée** (commutateurs et sources, ponts STP, plusieurs ponts ou voisins directs qui trahissent un switch non administrable, conflits d'adresse IP, adresses de redondance VRRP / HSRP / GLBP, une MAC pour plusieurs IP, un même nom sur plusieurs cartes, machines virtuelles).
- Type « machine virtuelle » (VMware, Hyper-V, VirtualBox, QEMU / KVM, Xen, Parallels, Docker).

### Modifié
- Latence : quand cet ordinateur est en Wi-Fi, chaque mesure est jugée **relativement à la passerelle** (notre propre lien radio n'est plus attribué aux autres) ; le **réveil d'une carte Wi-Fi en économie d'énergie** (premier écho bien plus lent) est reconnu ; une borne peut servir de point de passage.
- Le schéma place correctement un appareil derrière un équipement lui-même placé derrière un autre (commutateurs en cascade).

## [0.4.4] - 2026-12-01

### Corrigé
- Boutons et menus affichés sous forme de clés (« toolbar.scan », « nav.map »…) : un texte des fichiers de langue contenait un vrai retour à la ligne, ce qui rendait tout le fichier illisible. Les 7 langues sont réparées et un test vérifie désormais que chaque fichier se lit.
- Analyse du réseau : le logo joue l'animation de scan de la charte (l'œil suit le point et cligne, point jaune) au lieu de l'animation d'ouverture ; tant que l'avancement est inconnu, grand logo animé et barre d'attente au lieu d'un simple message.

## [0.4.3] - 2026-11-30

### Modifié
- Recherche des mises à jour à chaque démarrage (et non plus une fois par jour) : une nouvelle version est proposée dès le lancement suivant (kit rusty_kit v0.7.0).

## [0.4.2] - 2026-11-30

### Modifié
- Mise à jour : animation de travail pendant le téléchargement et l'installation, fenêtre maintenue ouverte (kit rusty_kit v0.6.0).

## [0.4.1] - 2026-11-30

### Corrigé
- Kit rusty_kit v0.5.1 : un fichier de réglages illisible est sauvegardé avant d'être remplacé.

## [0.4.0] - 2026-11-29

### Ajouté
- Écoute passive de trames (réglage facultatif, désactivé par défaut, durée réglable de 5 à 120 s, 30 s par défaut) pour affiner la topologie : voisins LLDP et CDP (lien « certain » câble, type annoncé, nom, port, plateforme), adaptateurs CPL vus par leurs trames de gestion HomePlug AV et MediaXtream (type « certain »), noms et classes de fabricant DHCP (options 12 et 60), noms et modèles mDNS et SSDP qui précisent le type d'un appareil inconnu. Section « Écoute passive » dans les infos réseau.
- Bibliothèque de capture chargée à l'exécution (Npcap sous Windows, libpcap sous Linux, via `libloading`) : aucune dépendance de liaison, le programme tourne et se compile sans elle. Absente, le réglage l'indique avec un lien vers npcap.com (rien n'est téléchargé). Écoute seule : rien n'est émis, aucune trame enregistrée, mode promiscuité désactivé par défaut (réglage).
- Bouton « Relancer en administrateur » dans les Paramètres, sur clic seulement, quand la capture est active sans droits élevés.

## [0.3.0] - 2026-11-29

### Modifié
- Kit rusty_kit v0.5.0 : vérification des mises à jour sans API GitHub, au plus une fois par 24 h, bouton « Vérifier maintenant » dans les Paramètres, message non bloquant si la limite est atteinte.
- Le balayage affiche ses étapes (ARP, noms DNS, pings, suivi de route, noms annoncés) avec l'étape en cours ; le suivi de route est maintenant une étape à part.

### Corrigé
- Le statut final des chargements reste visible 1 s : « Analyse terminée » sur la barre de progression et point vert / rouge du logo après un export.

### Ajouté
- Placement manuel « Placer derrière… » (clic droit sur un appareil, ou Maj + déposer sur un autre cadre) : la correction est mémorisée par adresse MAC dans les réglages, rejouée à chaque balayage, annulable par appareil ou globalement (bouton « Réinitialiser les placements »).
- Page « Infos réseau » : passerelle, serveurs DNS avec décision interne / externe (passerelle, cet ordinateur ou adresse privée = interne), table ARP avec noms (DNS inverse PTR, mDNS, NetBIOS), voisins IPv6 (NDP : `netsh` sous Windows, `ip -6 neigh` sous Linux). Repris dans le rapport Markdown et le JSON. Bail DHCP (serveur, bail obtenu / expire) lu via WMI sous Windows et nmcli sous Linux.
- Liens typés : câble, Wi-Fi, CPL ou inconnu, avec couleur par nature (légende sur l'écran et dans les exports). Un lien déduit est en pointillés et son info-bulle donne la nature, le niveau de confiance et l'indice utilisé.
- Déduction de topologie légère et sûre (réglage « Déduire la topologie », actif par défaut, ICMP seulement) : adaptateurs CPL d'après le fabricant, adresse MAC aléatoire (Wi-Fi), latence et gigue de cinq échos (Wi-Fi, câble, saut CPL ou répéteur), appareils au profil de latence d'un CPL ou répéteur rattachés à lui, même MAC pour plusieurs IP (répéteur ou mandataire ARP), suivi de route court vers une adresse publique pour repérer un double NAT (routeur en amont affiché). Non fait : écoute de trames (LLDP, CDP, HomePlug AV), qui exige Npcap ou les droits root.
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
