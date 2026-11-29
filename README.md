<p align="center">
  <img src="docs/images/banner.svg" alt="Stratus — a private cloud you can hold in your hand" width="100%">
</p>

<h3 align="center">A private, end-to-end encrypted cloud for the people in the room with you.<br>
One Linux laptop. No internet. No accounts. No company in the middle.</h3>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-1d1740?style=flat-square&logo=linux&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-4a3f9e?style=flat-square&logo=python&logoColor=white">
  <img alt="Bash" src="https://img.shields.io/badge/bash-2%2C900%2B%20lines-2d6a4f?style=flat-square&logo=gnubash&logoColor=white">
  <img alt="Tests" src="https://img.shields.io/badge/tests-511%20%C2%B7%20510%20passing-2d6a4f?style=flat-square">
  <img alt="Encryption" src="https://img.shields.io/badge/encryption-end--to--end-7ee2a8?style=flat-square">
</p>

<p align="center">
  <a href="#-download--run"><b>⬇&nbsp; Download &amp; run</b></a> &nbsp;·&nbsp;
  <a href="#-screenshots">Screenshots</a> &nbsp;·&nbsp;
  <a href="#-how-it-works">How it works</a> &nbsp;·&nbsp;
  <a href="#-security">Security</a> &nbsp;·&nbsp;
  <a href="#-team">Team</a>
</p>

---

## 💡 What Stratus is

Stratus turns **one ordinary Linux laptop** into a **private cloud for a local
network**: a classroom, a lab, a hostel floor, a team working offline. Everyone
on the same Wi-Fi or LAN cable opens Stratus in their terminal and gets:

- **Encrypted chat**: one-to-one, groups and a General room
- **An encrypted Drive**: keep files private, or share them with friends and groups
- **Project hosting**: send a website or app as a folder or a `.zip`. The host
  approves it, and it goes live on the network with a link for the people you
  choose: only you, chosen friends and groups, or everyone on the server

Everything stays on the host laptop and the drive it chose. **The host stores
only ciphertext and cannot read anyone's messages or files.** The keys never
leave the members' own laptops.

> Built for **CSET-213 Linux & Shell Programming** at **Bennett University**.
> It's meant to keep working after the demo.

### The problem it solves

<p align="center"><img src="docs/diagrams/today-vs-stratus.png" alt="Today: every laptop goes through the internet to a company cloud. With Stratus: laptops talk to one Stratus host on the same Wi-Fi or LAN." width="85%"></p>

Today, sharing a file or running a small project for classmates means
uploading it to someone else's cloud. That needs internet, an account and
trust in a company. Stratus does the same job **inside the room**: the
data never leaves the network, and nobody, not even the host, can read it.

---

## ✨ Features

| | |
|---|---|
| **Private servers on a network you choose** | Host on a specific Wi-Fi or LAN cable, or on every network the laptop is on. Each interface is its own choice: a server on Wi-Fi answers, announces and accepts connections on Wi-Fi alone. Members find it automatically (broadcast, then a subnet scan if broadcast is blocked) or type the short **join code**. |
| **A live list of nearby servers** | Each server appears once, with its address, machine name and the interface it was heard on, including a server on this same laptop. A server not heard for 8 s drops off, and one that stops disappears at once. |
| **Public or private, with a door policy** | Public servers are listed for everyone on the network; private ones answer nobody's search. Access can be open, need a **password**, or wait for the **host to approve** each person. An open server joins in one click; a locked one asks only for its password. |
| **End-to-end encrypted chat** | General, one-to-one and group conversations, delivered live. Each message is sealed separately for every member (AES-256-GCM, with the key wrapped for each person using ECDH P-256 + HKDF). |
| **Encrypted Drive** | My drive, Everyone, Friends and Group spaces, with upload, download, rename, delete and search. An upload goes to the space selected on the left (shown as *Uploading to*). Filenames are encrypted too. |
| **Live everywhere** | A new message, file, friend request, member, project request or pipeline stage refreshes the screens of the people it concerns at once. The host's approval list sits in Apps. |
| **Friends** | Friend requests decide who you can share files with directly. |
| **Project hosting with auto-detection** | Static sites, **Python** (Flask, FastAPI, Django, plain scripts), **Node.js** (Express and others), **Java** (single file, `src/` tree or plain Maven), plus a **SQLite** database built from `schema.sql`. No config file needed. |
| **Who may open each project** | Private (only the owner), Private + chosen friends and groups, or Public. The project listens on `127.0.0.1`; an **access proxy** on its public port lets a person in with a one-time ticket and checks every request against the current choice, so a change applies at once. |
| **Dependencies fetched for you** | `requirements.txt`, the imports in the code, or `package.json` are read, and the packages are **downloaded while the host reviews the project**. A missing Node.js or JDK is downloaded as a portable build. |
| **Honest refusals** | Go, Rust, C/C++, PHP, Ruby, .NET and the like are refused at once, with a clear reason. A desktop-window program (Tkinter, Pygame…) is refused too. |
| **Sandboxed projects** | Each project runs as a **systemd user service** in its own box: it can't see the host's home folder, has a read-only system and private `/tmp`, and is held to **cgroup** limits on RAM, CPU and tasks. If Ubuntu blocks the full box, the project still gets its limits and the host is told how to fix it. |
| **Limits sized to the laptop** | Low / Medium / High presets come from this machine's real RAM and cores. The review screen says *Fits*, *Needs more* (one-click allow) or *Too big for this laptop*. |
| **A Bash toolkit** | Install, system-setup, doctor, monitor, logs, backup, netcheck, service, servers and stop: ten scripts plus a shared library and the `stratus.sh` launcher (12 files, 2,965 lines). |
| **Zero setup** | First run installs everything by itself, asks for the administrator password **once**, and adds a Stratus icon to the Desktop and app menu. |

---

## 📸 Screenshots

All screenshots are of the real application, with three members.

<table>
<tr>
<td width="50%"><img src="docs/screenshots/home-screen.png" alt="Home screen"><br><sub><b>Home</b>: host a new server, open one of yours, or join one on this network.</sub></td>
<td width="50%"><img src="docs/screenshots/my-servers.png" alt="My Servers"><br><sub><b>My Servers</b>: every server on this laptop, its state, members and size.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/workspace-chat.png" alt="Encrypted chat"><br><sub><b>Chat</b>: the General room, groups and direct messages, end-to-end encrypted.</sub></td>
<td><img src="docs/screenshots/workspace-group.png" alt="Group chat"><br><sub><b>Group chat</b>: a project team's private conversation.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/workspace-drive.png" alt="Encrypted drive"><br><sub><b>Drive</b>: private files, shared with everyone, with a friend or with a group. An upload goes to the space open on the left.</sub></td>
<td><img src="docs/screenshots/workspace-friends.png" alt="Friends"><br><sub><b>Friends</b>: requests, and who you can share with.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/workspace-apps.png" alt="Hosted applications"><br><sub><b>Apps</b>: members' projects with who may open each one, and the host's live approval list.</sub></td>
<td><img src="docs/screenshots/review-project.png" alt="Project review"><br><sub><b>Review</b>: the host sees what a project is, what it needs and whether it fits, then approves.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/dashboard-server.png" alt="Host dashboard"><br><sub><b>Host dashboard</b>: network, visibility, access, and limits sized to this laptop.</sub></td>
<td><img src="docs/screenshots/dashboard-people.png" alt="Members"><br><sub><b>People &amp; Projects</b>: members, storage use, join and project requests.</sub></td>
</tr>
</table>

---

## 🧩 How it works

<p align="center"><img src="docs/diagrams/architecture.png" alt="Architecture: members' terminal apps talk to the Stratus control server over TCP/JSON. The server applies access rules, stores ciphertext in SQLite and an encrypted file store, and runs member projects in systemd boxes. A Bash toolkit operates the host." width="90%"></p>

- **One control server** (`core/server.py`) runs on the host laptop. Members
  connect with the terminal app (`core/interface/`, built with Textual) over a
  small length-prefixed JSON protocol on TCP port 5050.
- **The server never holds a key.** It stores ciphertext plus the list of
  devices each item was sealed for, and its access rules check that list on
  every request.
- **Projects go through a pipeline.** Detect → host review → download what it
  needs → build in a box → start in a box → health check → link sent to the
  member, or a plain-English reason if it failed.
- **Projects sit behind an access proxy** (`core/system/proxy.py`). The project
  listens on `127.0.0.1`; members reach it through the proxy on its public port
  with a one-time ticket from Apps → Open.
- **Bash operates the machine.** Installation, diagnostics, monitoring, logs,
  backups, the network, the systemd service and stopping everything cleanly.

### Joining a server

<p align="center"><img src="docs/diagrams/join-sequence.png" alt="Join sequence: broadcast, reply with name and join code, subnet scan if broadcasts are blocked, hello with password and device keys, let in or wait for approval, then encrypted traffic." width="80%"></p>

### End-to-end encryption

<p align="center"><img src="docs/diagrams/encryption-flow.png" alt="A message or file is encrypted once with a new random 256-bit key (AES-256-GCM). That key is wrapped separately for each chosen person with ECDH P-256 + HKDF + AES-GCM. The host stores only ciphertext and wrapped keys." width="90%"></p>

### Running a member's project

<p align="center"><img src="docs/diagrams/project-pipeline.png" alt="Project pipeline: member picks a folder or zip, Stratus detects it, the host reviews (fits, needs more RAM, or too big), then queued, built, started, health checked, and either running with a link or failed with a plain reason." width="75%"></p>

### The Bash toolkit

Every command goes through one entry point, `./stratus.sh`:

| Command | What it does |
|---|---|
| `./stratus.sh` | Open Stratus (first run sets everything up by itself) |
| `./stratus.sh doctor` | 40+ health checks with plain-English fixes |
| `./stratus.sh monitor` | Live view of CPU, memory, disk and per-app resource use (`--watch`) |
| `./stratus.sh logs` | Log sizes, errors and activity; `--rotate` compresses old logs |
| `./stratus.sh backup` | Create, list, verify and restore snapshots of a server |
| `./stratus.sh netcheck` | Address, subnet, ports, firewall (reads `ufw.conf`, so it works without root) and reachability; `--fix` opens ports |
| `./stratus.sh service install` | Start the server automatically at boot (systemd user service) |
| `./stratus.sh servers` | My Servers; `--list`, `--scan PATH`, `--forget N`, `--delete N` as text |
| `./stratus.sh stop` | Stop the server and every project cleanly (`--status` to just look) |
| `./stratus.sh setup` | Ask again for the one-time administrator step |
| `./stratus.sh install` | Re-run the installer by hand (normally automatic) |
| `./stratus.sh test` | Run the automated test suite |

Every script answers `--help`. **[docs/GUIDE.md](docs/GUIDE.md)** explains each
one line by line.

---

## 🔒 Security

- **End-to-end encryption.** AES-256-GCM for content and ECDH P-256 + HKDF to
  wrap each content key per recipient. Filenames are encrypted too. The host
  can see *who* talks and *when*, never *what*.
- **The host is only an admin from its own seat.** Admin rights need both a
  connection from the host machine itself *and* the host's own device
  identity. A hosted app on the same laptop doesn't get admin rights.
- **Projects are boxed.** Builds (`pip install`, `npm install`, `javac`) and
  running apps are both confined. They can't see `~/.config/stratus`, the host's
  documents or other processes, and are held to RAM/CPU/task limits.
- **Safe uploads.** Archives are checked for path traversal, symlinks,
  hardlinks and decompression bombs before a single byte is written.
- **Projects open only for the people chosen.** Private, chosen friends and
  groups, or Public, enforced on the server and by an access proxy with
  one-time tickets. Members never see a project's paths, command or process.
- **A review screen, not a virus scanner.** It shows what an upload *does*
  (reads outside its folder, starts programs, sends data out), so the host
  makes an informed decision. It doesn't claim to detect malware.
- **Door policy.** Public or private servers, with a password and/or host
  approval for each new member. Members can be kicked, banned or removed.

**[docs/SECURITY.md](docs/SECURITY.md)** has the full threat model and the
issues found and fixed in review. It also lists the known limitations, most
importantly that messages are encrypted but **not signed**.

---

## 🗂 Project layout

```
stratus.sh              One entry point for everything (self-installs on first run)
shell/                  The Bash toolkit
  ├── lib/common.sh     Shared colours, logging, guards and helpers
  ├── install.sh        First-run setup: venv, packages, runtimes, launcher
  ├── system-setup.sh   The one root step (packages, AppArmor userns, linger)
  ├── doctor.sh         Health checks
  ├── monitor.sh        Live resource dashboard
  ├── logs.sh           Log viewing and rotation
  ├── backup.sh         Snapshot and restore
  ├── netcheck.sh       Network diagnostics
  ├── service.sh        systemd service installation
  ├── servers.sh        Multi-server management
  ├── stop.sh           Stop a server and its projects cleanly
  └── assets/           The launcher icon
core/                   The platform (Python)
  ├── security/         Envelope encryption and device identity
  ├── platform/         Database, membership rules, wire protocol, session
  ├── system/           Storage, sandbox, deployment, detection, prefetch,
  │                     portable runtimes, access proxy, presets, network,
  │                     Wi-Fi, registry
  ├── interface/        The Textual terminal application
  ├── server.py         The control server
  └── client.py         Command-line client
tests/                  511 automated tests in 28 files (+ small fixture projects)
docs/                   Guide, architecture, hosting, security, testing,
                        screenshots and diagrams
```

| Document | What it covers |
|---|---|
| **[docs/GUIDE.md](docs/GUIDE.md)** | Every folder and every script, explained |
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | How the pieces fit and why they were split that way |
| **[docs/HOSTING.md](docs/HOSTING.md)** | Writing and sending your own project |
| **[docs/SECURITY.md](docs/SECURITY.md)** | Threat model, encryption design, review findings, limitations |
| **[docs/TESTING.md](docs/TESTING.md)** | How the tests are organised, and the manual checklist |

---

## 🧪 Testing

**511 automated tests in 28 files** (a fresh full run: 510 pass, 1 is skipped
with a stated reason): encryption, membership rules, the wire protocol,
detection of every project type, the deployment pipeline, project access and
the access proxy, the sandbox fallbacks, network discovery, live updates, the
terminal interface, and every shell script (syntax, strict mode, `--help`,
exit codes).

```bash
./stratus.sh test                  # built-in runner (unittest)
python3 -m pytest tests            # or with pytest, if installed
```

The suite was also checked end to end on Ubuntu with a second identity. Flask,
plain Python, Express, plain Node.js, Java, static sites and a SQLite project were
sent, approved, built with their downloaded packages and reached **Running**
with HTTP 200. Go and C++ projects were refused. The team also tested it as
3 people on 3 devices on one network.

### What Stratus does not try to do

- **Defend against a hostile host with physical access.** It can't read stored
  messages, but it controls the software it runs.
- **Hide metadata.** Who talks to whom, and when, is visible to the host. Only
  the content is protected.
- **Detect malware.** The review screen informs; it doesn't certify.
- **Replace a real cloud provider.** It's deliberately local and small.

---

## 👥 Team

**Group project: CSET-213 Linux & Shell Programming, Bennett University**  
Supervisor: **Nitin Shukla**

| Name | Enrolment |
|---|---|
| Vivaswaan Singh Shekhawat *(Team Lead)* | S25CSEU0682 |
| Shaurya Jain | S25CSEU0633 |
| Vansh Negi | S25CSEU0671 |

---

## ⬇ Download & run

Stratus runs on **Linux** (Ubuntu, Debian, Linux Mint, Kali, Pop!_OS, Fedora,
Arch, Manjaro, openSUSE…). It needs only **Python 3.10+** and **git** (or use
**Code → Download ZIP** on GitHub). Everything else is set up automatically.

### Step 1: Get the code

**Option A: clone with git** (recommended, easy to update later)

```bash
git clone https://github.com/Shaurya1510/stratus.git
cd stratus
```

To update later, run `git pull` inside the folder.

**Option B: download the ZIP** (no git needed)

1. On this GitHub page, click the green **Code** button → **Download ZIP**.
2. Unzip it and open a terminal in the folder:

```bash
cd ~/Downloads
unzip stratus-main.zip
cd stratus-main
```

### Step 2: Make sure Python and git are there

Most distributions already have them. If not, run the line for your system:

| Distribution | Command |
|---|---|
| Ubuntu · Debian · Linux Mint · Kali · Pop!_OS · Zorin | `sudo apt update && sudo apt install -y git python3 python3-venv` |
| Fedora · RHEL · CentOS Stream · Rocky · Alma | `sudo dnf install -y git python3` |
| Arch · Manjaro · EndeavourOS | `sudo pacman -S --needed git python` |
| openSUSE (Leap / Tumbleweed) | `sudo zypper install -y git python3` |

### Step 3: Run it

```bash
./stratus.sh
```

That's all. **The first run sets everything up by itself:**

- creates its own Python environment in `.runtime/` and installs its packages
- asks for your password **once** (a pop-up window, or in the terminal) to install
  any missing system packages, allow the project sandbox, and keep the server
  running after you log out. It remembers your answer, and saying no is fine.
- downloads a portable **Node.js** or **JDK** if your laptop doesn't have one
- adds a **Stratus icon** to your Desktop and app menu, so next time you can
  just double-click it

Then the Stratus home screen opens: **Host a New Server** on this laptop, or
**Join a Server on this network**.

> If you see `Permission denied` (a ZIP sometimes loses the executable bit),
> run `bash stratus.sh` once and it fixes itself.

### Everyday commands

```bash
./stratus.sh              # open Stratus
./stratus.sh doctor       # check everything is healthy
./stratus.sh servers      # your servers: start, stop, dashboard, workspace
./stratus.sh stop         # stop the server and all projects
./stratus.sh test         # run the test suite
```

### Troubleshooting

| You see | Do this |
|---|---|
| *"Member projects get RAM and CPU limits but are not hidden from your files"* | Ubuntu 23.10+ blocks the full sandbox. Run `./stratus.sh setup` and accept, or by hand: `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`, then `echo kernel.apparmor_restrict_unprivileged_userns=0 \| sudo tee /etc/sysctl.d/60-stratus-userns.conf` |
| The server stops when you log out | `sudo loginctl enable-linger $USER` (or `./stratus.sh setup`) |
| *"needs packages from the internet"* | The host laptop needs internet once to download a project's packages. Projects with no dependencies build fully offline. |
| Others can't find your server | `./stratus.sh netcheck --fix`, or share the **join code** shown on the dashboard |
| Joining times out | The firewall (ufw) drops the connection. `./stratus.sh netcheck --fix` opens the Stratus ports; `./stratus.sh doctor` shows the firewall check |
| Your project warns that it *listens on every address* | Make it listen on `$HOST` (Stratus sets it to `127.0.0.1`) so members reach it only through the access check |
| Anything else | `./stratus.sh doctor` tells you what is wrong and how to fix it |

---

<p align="center"><sub>Coursework for Bennett University · CSET-213 Linux &amp; Shell Programming · Not licensed for redistribution.</sub></p>
