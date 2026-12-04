<p align="center"><img src="assets/img/logo-app-128.png" alt="Rusty NetMac" width="96"></p>

# Rusty NetMac

Map the local network from the MAC addresses of its devices: maker, deduced type,
probable connection, names; export the map as an image, PDF, SVG or Markdown report.
Part of the **Rusty Suite**.

*Français plus bas.*

## What it does

1. Lets you choose what to analyse: the main connection (default), any network adapter,
   or a typed range (CIDR such as `192.168.1.0/24`, or `start-end`; a warning above a
   /22, refused above a /20). Only that network is scanned.
2. Wakes up every address of the range (1024 by default) so the system learns its MAC
   address, and tries a few common ports (web, file sharing, printing, remote desktop,
   cameras) to guess what each device is. **No administrator rights needed.**
3. Reads the neighbour table of the system, looks up each maker in the IEEE registry
   (58 000+ blocks, built in) and resolves names (reverse DNS).
4. Draws the map: Internet → gateway → this computer, network equipment, probable Wi-Fi
   devices, and devices whose connection cannot be determined. Four layouts (tree,
   clusters by subnet / maker / type, radial, grid), free pan, wheel zoom, movable boxes,
   an icon per device type, and links typed cable / Wi-Fi / powerline / unknown with a
   confidence level and the clue used (hover a dashed link).
5. « Network info » page: gateway, DNS servers (internal or not), ARP table with names,
   IPv6 neighbours.

Light and read-only: ICMP echoes, ARP / NDP tables and DNS-level lookups only. Optional
settings: operating-system detection (TTL, mDNS / NetBIOS names; off by default) and
topology deduction (latency relative to the gateway, Wi-Fi power-save wake-up, repeater /
powerline hints, groups behind a box without an IP address, double NAT). Optional passive
frame listening (LLDP, CDP, EDP, MNDP, STP / RSTP / PVST+, HomePlug AV, DHCP, mDNS, SSDP,
ARP; off by default, listen-only) loads Npcap / libpcap at run time if installed; the app
works without it. Optional SNMP v2c reading of managed switches (read-only, off by
default; the community is sent in clear text) gives the port each device is plugged into.

A cross-analysis lists switches (and how they were identified), STP bridges and distance to
the root, IP address conflicts and redundancy addresses (VRRP, HSRP, GLBP), one MAC for
several IPs, one name on several cards (same machine), virtual machines.

## What cannot be known (and is shown as such)

- **Unmanaged switches** have neither an IP nor a visible MAC address: they are never
  seen directly. They are *suggested* (dashed « probable » header) when several devices
  share one port of a managed switch (SNMP), when several STP bridges or direct neighbours
  reach this computer, or when devices share the same extra latency.
- Phones and tablets often use a **random MAC address** for privacy: their maker is then
  unknown; they are shown as probable Wi-Fi devices.
- Every deduced type is marked as probable; only the gateway and this computer are certain.

## Exports

PNG (double resolution), PDF, SVG (editable), Markdown (device table + Mermaid diagram
readable on GitHub / GitLab), JSON (full data). Exports use a light, printable palette
and the built-in Inter font.

## Licence

GNU GPL v3 or later. Maker database: IEEE public registry, through the Wireshark
`manuf` file (`tools/gen_oui.py` regenerates `data/oui.tsv.gz`). Inter font: SIL Open
Font License (`assets/fonts/Inter-OFL.txt`).

---

# Rusty NetMac (français)

Cartographiez le réseau local à partir des adresses MAC : fabricant, type déduit,
raccordement probable, noms ; export en image, PDF, SVG ou rapport Markdown.

- Analyse sans droits administrateur ; réseau à analyser au choix (carte ou plage saisie).
- Schéma interactif (arbre, regroupements, radial, grille), icônes, liens typés avec
  niveau de confiance, page d'infos réseau (DNS, ARP, IPv6).
- Registre IEEE intégré (plus de 58 000 blocs), noms DNS inverses.
- Commutateurs repérés par LLDP, CDP, EDP, MNDP, STP (même sans adresse IP) et, en option,
  SNMP (port de chaque appareil). Un switch non administrable n'est jamais vu directement :
  il est suggéré (en-tête « probable ») par un port partagé, plusieurs ponts STP ou une
  même latence supplémentaire. Analyse croisée : conflits d'IP, VRRP / HSRP, même machine à
  plusieurs cartes, machines virtuelles.
- 7 langues, interface Rusty Suite, mise à jour vérifiée, **portable**.
