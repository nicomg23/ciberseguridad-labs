# Laboratorio de Pentesting y Detección: Nmap + Kali Linux + Wazuh

## Resumen

Laboratorio propio, aislado y controlado, construido para practicar las fases clásicas de un pentest (reconocimiento, escaneo, enumeración y verificación de hallazgos) y, simultáneamente, demostrar cómo un SIEM (Wazuh) detecta esa misma actividad desde el lado defensivo.

> **Nota ética**: todo lo documentado acá ocurrió en un entorno 100% propio y aislado de internet (red NAT interna de VirtualBox, sin exposición hacia afuera). Ningún sistema de terceros fue escaneado, atacado ni accedido. Este informe tiene fines educativos y de portfolio.

---

## 1. Arquitectura del laboratorio

| Rol | Sistema | IP | Función |
|---|---|---|---|
| Atacante | Kali Linux 2026.2 | DHCP (red NAT) | Nmap, Gobuster, Hydra, FTP/SMB clients |
| Víctima | Debian 13 | `10.0.2.4` | Apache, vsftpd, Samba (servicios deliberadamente mal configurados) |
| SIEM | Debian 13 | `10.0.2.7` | Wazuh Manager + Indexer + Dashboard |

**Red**: las tres máquinas virtuales se configuraron bajo una **NAT Network** de VirtualBox. Este modo permite que las VMs se vean entre sí (a diferencia del NAT simple) y mantengan salida a internet para actualizaciones, sin quedar nunca expuestas hacia afuera — ninguna conexión entrante desde internet puede alcanzar las VMs sin una regla explícita de port forwarding, que no se configuró en ningún momento.

```
                    ┌─────────────────────┐
                    │   Red NAT Network   │
                    │   (10.0.2.0/24)     │
                    └──────────┬──────────┘
                               │
        ┌──────────────────────┼──────────────────────┐
        │                      │                       │
   ┌────┴─────┐          ┌─────┴──────┐         ┌──────┴──────┐
   │   Kali   │          │  Debian    │         │   Debian    │
   │(atacante)│ ───────► │  Víctima   │ ──────► │    SIEM     │
   │          │  ataques │ 10.0.2.4   │  agente │  10.0.2.7   │
   └──────────┘          └────────────┘         └─────────────┘
```

---

## 2. Servicios vulnerables configurados (a propósito)

Sobre la VM víctima se instalaron y configuraron intencionalmente tres servicios con fallas comunes de configuración, para tener hallazgos reales que enumerar:

- **Apache 2.4.71**: directorio `/backup` creado sin enlace visible desde la página principal (descubrible solo por fuerza bruta de directorios).
- **vsftpd 3.0.5**: login anónimo habilitado (`anonymous_enable=YES`).
- **Samba 4**: recurso compartido `[compartido]` con `guest ok = yes` (sin autenticación).

---

## 3. Metodología

Se siguieron las cuatro fases estándar de un pentest de caja negra:

1. **Reconocimiento** — descubrir qué hosts están activos en la red.
2. **Escaneo** — identificar puertos abiertos en el objetivo.
3. **Enumeración** — determinar versiones de software y contenido específico detrás de cada puerto.
4. **Verificación de hallazgo** — confirmar que cada mala configuración es efectivamente explotable.

---

## 4. Comandos y resultados

### Reconocimiento de red

```bash
sudo nmap -sn 10.0.2.0/24
```
Identificó los hosts activos en la red NAT, incluyendo la víctima (`10.0.2.4`) y el SIEM (`10.0.2.7`).

### Escaneo completo de puertos (SYN scan)

```bash
sudo nmap -sS -p- -T4 10.0.2.4
```

```
PORT    STATE SERVICE
21/tcp  open  ftp
22/tcp  open  ssh
80/tcp  open  http
139/tcp open  netbios-ssn
445/tcp open  microsoft-ds
```

`-sS` envía solo el primer paquete del handshake TCP (SYN) sin completar la conexión — técnica de escaneo más silenciosa que un connect scan completo. `-p-` escanea los 65535 puertos, no solo los 1000 más comunes.

### Detección de versiones y scripts NSE

```bash
sudo nmap -sV -sC -p 21,22,80,139,445 10.0.2.4
```

Hallazgos relevantes del output:

```
21/tcp open ftp vsftpd 3.0.5
| ftp-anon: Anonymous FTP login allowed (FTP code 230)
|_-rw-r--r-- 1 0 0 20 Dec 02 16:43 info.txt

80/tcp open http Apache httpd 2.4.71 ((Debian))

139/tcp open netbios-ssn Samba smbd 4
445/tcp open netbios-ssn Samba smbd 4
| smb2-security-mode:
|_  Message signing enabled but not required
```

El script `ftp-anon` confirmó automáticamente el login anónimo y listó el contenido del directorio sin intervención manual. La nota sobre `Message signing enabled but not required` en SMB es una observación de configuración relevante (riesgo teórico de ataques de relay SMB), documentada aunque no explotada en este laboratorio.

### Enumeración de directorios web

```bash
gobuster dir -u http://10.0.2.4 -w /usr/share/wordlists/dirb/common.txt
```

```
backup       (Status: 301) [Size: 345] [--> http://10.0.2.4/backup/]
index.html   (Status: 200) [Size: 10703]
```

Gobuster descubrió el directorio `/backup`, no enlazado desde la página principal.

### Enumeración de Samba

```bash
smbclient -L //10.0.2.4 -N
```

```
Sharename       Type      Comment
---------       ----      -------
compartido      Disk
```

El flag `-N` fuerza una conexión sin credenciales; el recurso `compartido` se listó sin pedir autenticación, confirmando la configuración insegura.

---

## Hallazgos y evidencia de explotación

| # | Servicio | Vulnerabilidad | Evidencia |
|---|---|---|---|
| 1 | Apache (80) | Directorio sensible sin enlazar pero accesible | `gobuster` + `curl http://10.0.2.4/backup/notas.txt` devolvió el contenido sin autenticación |
| 2 | Samba (139/445) | Recurso compartido sin autenticación | `smbclient -L -N` listó el recurso `compartido` |
| 3 | FTP (21) | Login anónimo habilitado | Sesión interactiva: login, `ls`, `get info.txt` — descarga exitosa sin credenciales |

### Evidencia 1 — Acceso no autenticado a Apache

```bash
curl http://10.0.2.4/backup/notas.txt
```
```
archivo de prueba - hallazgo del laboratorio
```

### Evidencia 2 — Sesión FTP anónima completa

```
ftp 10.0.2.4
Name: anonymous
230 Login successful.
ftp> ls
-rw-r--r--  1 0  0  20 Dec 02 16:43 info.txt
ftp> get info.txt
226 Transfer complete.
```

---

## 6. Detección con Wazuh

Se desplegó un stack Wazuh (manager + indexer + dashboard) en una VM separada, con el agente instalado sobre la máquina víctima, para correlacionar la actividad generada por los pasos anteriores.

### 6.1 Resultado en el dashboard (ventana de 24 horas)

- **475 eventos totales** registrados durante las pruebas.
- **15 eventos de "Authentication failure"**.
- **9 eventos de "Authentication success"**.
- Clasificación automática bajo **MITRE ATT&CK**: *Password Guessing, Valid Accounts, SSH, Sudo and Sudo Caching, Brute Force, Create Account*.

Esto demuestra que las mismas acciones documentadas en la sección de hallazgos (conexión FTP anónima, acceso SSH, escaneo de puertos) quedaron registradas y clasificadas automáticamente por el SIEM según técnicas reconocidas de ataque, sin necesidad de reglas personalizadas adicionales.

### Prueba de fuerza bruta SSH

```bash
hydra -l root -P /tmp/pass_cortas.txt ssh://10.0.2.4 -t 4
```

Generó múltiples intentos fallidos consecutivos de autenticación, visibles en el dashboard bajo la categoría "Brute Force" del panel MITRE ATT&CK.

<img width="1031" height="844" alt="WhatsApp Image 2026-12-02 at 20 55 51" src="https://github.com/user-attachments/assets/45f4ac3f-279e-4ac1-81af-c7856440b10e" />

---

## 7. Troubleshooting documentado

Parte del valor de este laboratorio estuvo en diagnosticar y resolver problemas reales de infraestructura, no solo ejecutar comandos de un tutorial:

- **Instalación interrumpida de paquetes** (`dpkg --configure -a` para reparar estado inconsistente de apt).
- **Configuración inválida de vsftpd**: comandos de shell pegados por error dentro del archivo `/etc/vsftpd.conf`, causando `status=2/INVALIDARGUMENT` en el servicio — resuelto limpiando el archivo.
- **URL de instalador desactualizada**: `wazuh-install.sh` bajo el esquema `/4.x/` devolvía una respuesta XML de error en lugar del script; se resolvió identificando el esquema de versión vigente (`/4.14/`).
- **Falta de espacio en disco** durante la instalación de Wazuh dashboard: diagnosticado vía log (`/var/log/wazuh-install.log`, error "No queda espacio en el dispositivo"), resuelto expandiendo la partición raíz con `fdisk`, `resize2fs` y recreación de la partición swap.
- **Problema de copy-paste entre host y VM**: resuelto estableciendo una sesión SSH desde Kali hacia la víctima, evitando la dependencia del portapapeles compartido de VirtualBox (que requiere Guest Additions y X11).

---

## 8. Lecciones aprendidas

- Un escaneo de puertos simple, combinado con scripts NSE por defecto (`-sC`), ya es suficiente para descubrir vulnerabilidades de configuración reales sin necesidad de herramientas de explotación avanzadas.
- La correlación automática de eventos bajo el framework MITRE ATT&CK en Wazuh permite identificar técnicas de ataque sin escribir reglas de detección personalizadas desde cero.
- Gran parte del trabajo real de un laboratorio de este tipo está en la resolución de problemas de infraestructura (particionado de disco, gestión de paquetes, redes virtuales) tanto como en el uso de las herramientas ofensivas en sí.

---

## 9. Herramientas utilizadas

`Nmap` · `Gobuster` · `smbclient` · `Hydra` · `VirtualBox (NAT Network)` · `Wazuh 4.14` · `Kali Linux 2026.2` · `Debian 13`
