# AGENTS.md — Debian 13 (Trixie) LEMP Stack

This file defines overall system, security, and architectural rules for AI agents working on this repository.

> **Project Placeholder:** Replace `<app>` with the project's short lowercase identifier (e.g., `myapp`, `wg-web`, `panel`) across system users, paths, sockets, and `systemd` units as needed.

---

## 1. Environment & Target Architecture
- **OS:** Debian GNU/Linux 13 (`trixie`) — `systemd` init, `bash` shell.
- **Deployment Target:** Local VM server snapshot. All setup steps, configurations, and build scripts must be deterministic and reproducible on production without external package managers.
- **Pre-installed Infrastructure:** Nginx and MariaDB are pre-installed and managed via `systemd`.
- **Privilege Boundaries:** `sudo` is permitted for system setup and service configuration.

---

## 2. User Isolation & Least Privilege
- **Service Account:** All application processes must run under a dedicated unprivileged system user (`<app>`) where possible.
- **Filesystem Ownership & Permissions:**
  - `/var/www/html/<app>/` (Frontend): Read-only for Nginx (`0750` directories, `0640` files; Nginx write access is strictly forbidden).
  - `/opt/<app>/` (Backend binaries, build artifacts, portable libs): Owned by `<app>:<app>`.

---

## 3. Package, Repository & Path Policy
- **Debian 13 Stable Only:** Install OS packages exclusively from official `trixie` repositories via `sudo apt update && sudo apt install -y <pkg>`.
- **Third-Party Repositories:** Permitted **only** when strictly necessary, using modern Debian 13 conventions:
  - GPG keys in `/etc/apt/keyrings/<name>.gpg` (never `apt-key` or `/etc/apt/trusted.gpg.d/`).
  - DEB822 `.sources` files in `/etc/apt/sources.list.d/<name>.sources` specifying `Signed-By:` and `Suites: trixie`.
- **System & Project Package Managers (FORBIDDEN):** **NEVER** invoke `pip`, `pipx`, `poetry`, `conda`, `npm`, `yarn`, `pnpm`, `cargo`, `snap`, or `flatpak` globally or inside the project repository, `/opt/<app>/`, or `/var/www/html/<app>/`.
- **User-Home Sandbox Exception (`~/`):**
  - You **are permitted** to install and run `npm` packages strictly inside the current user's home directory (e.g., `~/agent-tools/` or `~/.local/share/agent-tools/`).
  - You may use Node.js, React, Tailwind CSS, Vite, or other npm tools inside `~/` as a local generator/testing workbench to prototype, test, or compile static web content, CSS, and assets.
  - **Strict Isolation:** Never place `package.json`, lockfiles, `node_modules/`, or build configs inside the project repo, `/opt/<app>/`, or `/var/www/html/<app>/`. Only copy final, standalone static deliverables into the project.
- **Portable Binaries & Libraries:**
  - Non-`apt` binaries or shared libraries **must** reside exclusively under `/opt/<app>/` (`/opt/<app>/bin`, `/opt/<app>/lib`).
  - **NEVER** write to `/usr/local/`, `/usr/bin/`, `/usr/lib/`, or `/etc/ld.so.conf*`.

---

## 4. Network & IPC Security (Unix Domain Sockets Only)
- **Zero TCP Ports:** **NEVER** bind the C/C++ API or MariaDB to TCP sockets (`0.0.0.0:<port>` or `127.0.0.1:<port>`).
- **Nginx ↔ Backend API:**
  - API binds to `/run/<app>/<app>.sock` inside a `systemd`-managed directory (`RuntimeDirectory=<app>`, `RuntimeDirectoryMode=0750`).
  - Socket permissions: `0660`, ownership `<app>:www-data`.
  - Nginx reverse proxy directive: `proxy_pass http://unix:/run/<app>/<app>.sock:;`.
- **Backend API ↔ MariaDB:**
  - Connect exclusively via `/run/mysqld/mysqld.sock`.
  - Authenticate via MariaDB `unix_socket` plugin as `<app>` (zero database passwords stored on disk).
  - Use parameterized prepared statements (`mysql_stmt_*`) for **all** SQL queries. Raw string interpolation into SQL is strictly forbidden.

---

## 5. Backend Engineering Rules (C / C++)
- **Language & Build System:** Modern **C (C17/C23)** or **C++ (C++20/C++23)** built with Debian's `build-essential`, `cmake`, and `pkg-config`.
- **Mandatory Compiler Hardening Flags:**
  ```cmake
  -Wall -Wextra -Wpedantic -Werror=format-security -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie
  ```
- **Pre-Approved Debian 13 Libraries (Use Freely):**
  - `libmicrohttpd-dev` (HTTP server over Unix domain socket)
  - `libmariadb-dev` (MariaDB C connector over Unix socket)
- **Minimum Framework Policy (STOP & ASK):** Before introducing any external library, framework, or source-compiled dependency not listed above, **stop and ask the user for explicit approval**.

---

## 6. Frontend Engineering Rules (Self-Contained Web Stack)
- **Location:** Serve all frontend assets exclusively from `/var/www/html/<app>/`.
- **Deployed Tech Stack:** **Plain HTML5, compiled CSS3, and Vanilla JavaScript (ES2023+)** only. The deployed `/var/www/html/<app>/` directory and project repo must require zero build steps, zero transpilation, and zero runtime dependencies on Node/npm.
- **Home-Directory Generation Workflow:** If using React, Tailwind CSS, or Node.js tools in `~/agent-tools/` to generate pages or stylesheets, export only flat, self-contained static files (`.html`, compiled `.css`, vanilla `.js`, `.svg`) into the repository and `/var/www/html/<app>/`.
- **Forbidden Runtime Dependencies:** **NEVER** rely on external CDNs, runtime browser compilers (e.g., Babel/Tailwind Play CDN), or `node_modules` references in deployed files.
- **Asset Generation:** Prefer pre-rendered SVGs and static local assets over heavy client-side JS frameworks.

---

## 7. Privileged System Operations Bridge (When Needed)
- The C/C++ API must **never** run as `root` or hold elevated Linux capabilities (`CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, etc.).
- If the application requires root-level system actions (e.g., network configuration, service reloads, firewall rules, hardware/system queries), create a dedicated unprivileged helper user/script with tightly scoped `sudoers` rules (`/etc/sudoers.d/<app>`) restricted to exact command paths and arguments.

---

## 8. Agent Workflow & Verification Checklist
Before marking any task complete, verify:
1. **Reproducibility & Cleanliness:** The project repository, `/opt/<app>/`, and `/var/www/html/<app>/` contain **zero** `node_modules`, `package.json`, lockfiles, or references to home-directory paths (`~/`), and deploy cleanly on a fresh Debian 13 snapshot without `npm` or other forbidden package managers.
2. **Zero TCP Listeners:** `ss -tulpn` confirms zero TCP listeners for the API or MariaDB.
3. **Clean Hardened Build:** All C/C++ code compiles cleanly with zero warnings under the mandatory hardening flags in Section 5.
4. **Strict Permissions:** File permissions match Section 2 (`0750`/`0640` web root, `0660` Unix socket owned by `<app>:www-data`, `0750` privileged helper if present).
