<p align="center"><img src="assets/img/logo-app-128.png" alt="Rusty NetMac" width="96"></p>

# Rusty NetMac

Map the local network from the MAC addresses of its devices: maker, deduced type,
probable connection, names; export the map as an image, PDF, SVG or Markdown report.
Part of the **Rusty Suite**.

*Français plus bas.*

## What it does

1. Finds the active network connection (address, mask, gateway).
2. Wakes up every address of the subnet (at most 1024) so the system learns its MAC
   address, and tries a few common ports (web, file sharing, printing, remote desktop,
   cameras) to guess what each device is. **No administrator rights needed.**
3. Reads the neighbour table of the system, looks up each maker in the IEEE registry
   (58 000+ blocks, built in) and resolves names (reverse DNS).
4. Draws the map: Internet → gateway → this computer, network equipment, probable Wi-Fi
   devices, and devices whose connection cannot be determined.

## What cannot be known (and is shown as such)

- **Unmanaged switches** have neither an IP nor a visible MAC address: they cannot be
  detected. Devices behind them appear under « wired or Wi-Fi (undetermined) », linked
  with dashed lines (*probable*).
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

- Analyse sans droits administrateur (1024 adresses au plus).
- Registre IEEE intégré (plus de 58 000 blocs), noms DNS inverses.
- Les switchs non administrables et les adresses MAC aléatoires ne sont pas détectables :
  ils sont présentés comme tels, avec des liens « probables » en pointillés.
- 7 langues, interface Rusty Suite, mise à jour vérifiée, **portable**.
