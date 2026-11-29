# Hosting a project on Stratus

## Sending a project

In the workspace, open **Apps** and send a project folder or a `.zip`. You do
not need to write any configuration file: Stratus reads the files and works out
how to run the project.

| Project | How Stratus recognises it |
|---|---|
| Static website | `index.html` (also under `public/` or `dist/`) |
| Built site | `package.json` with a `build` script; the output is served as a static site |
| Python | `app.py`, `main.py` or a file with `if __name__ == "__main__"`; Flask, FastAPI and Django are recognised from the imports |
| Node.js | `package.json` with a `start` script or a main file; Express is recognised |
| Java | a class with a `main` method, also inside a `src/` tree; compiled with `javac`, run with `java` |
| SQLite | `.sql` files become a SQLite database in the project's data folder |

A project wrapped in one extra folder is handled. If your project already has a
`stratus.yaml`, it is honoured as written.

Languages Stratus does not run — Go, Rust, C/C++, PHP, Ruby and .NET — are
refused at once, with the reason, before the host ever sees the request.

## Dependencies

While the host is reviewing your request, Stratus downloads what the project
needs: Python packages from `requirements.txt` or from the imports in the code,
and Node packages from `package.json`. If the project needs Node.js or Java and
the host laptop has neither, a portable Node.js or JDK is downloaded
automatically. Projects with no dependencies build fully offline.

## What your project gets

| Variable | Meaning |
|---|---|
| `$PORT` | The port to listen on. Never hard-code a port. |
| `$HOST` | The address to listen on (`127.0.0.1`). Listen on it, not on `0.0.0.0`, so members reach your project only through the access check. |
| `$STRATUS_DATA_DIR` | A writable folder that survives restarts and redeploys. |
| `$HOME` | Set to your data directory, so tools that write to `~` stay inside it. |

**Your project works if it is one process, listening on `$HOST` and `$PORT`,
speaking HTTP.** When it is running, it appears in **Apps** with an address like
`http://192.168.1.7:8002`.

## Who may open it

When you press **Run a project…** you choose who may open it:

| Choice | Who can see and open it |
|---|---|
| Private | Only you (and the host) |
| Private + chosen | You and the friends and groups you tick |
| Public | Everyone on the server |

You (or the host) can change it later with **Apps → Access…**. The choice is
enforced on the server: the Apps list shows a project only to the people
allowed. An access proxy sits on the project's public port; **Open** asks the
server for a one-time ticket, and every request after that is checked against
the current choice, so a change applies at once. A project that ignores `$HOST`
and listens on every address still runs, but its log warns that its port can be
reached past the check.

## Full-stack projects

Have the backend serve the built frontend: a Flask or Express app that serves
`dist/` is a single process on a single port and is hosted as one project. If
you prefer, send the built frontend and the API as two projects; they get
separate addresses.

## What is not supported

- **Separate database services** such as Postgres, MySQL or Redis. Use SQLite
  inside `$STRATUS_DATA_DIR`.
- **More than one process per project.** Send a worker and a web server as two
  projects.
- **Anything that must bind a fixed port.** The port is assigned to you.
- **Anything needing root**, systemd units of its own, or Docker.

## Approval and limits

The host sees who sent the project, what was detected, its estimated memory
against the per-project limit, and which files touch the network, start other
programs or reach outside the project. That is an informed review, not a virus
scan. With the Low and Medium presets every project waits for approval.

Limits come from the host laptop: memory per project is 16% (High), 8% (Medium)
or 3% (Low) of total RAM, after a reserve of 0.5–2 GB is kept for the host, and
CPU is limited in cores. A project that needs a little more can be allowed with
one click; one too big for the laptop cannot be approved. Uploads are capped
both as an archive and once unpacked, so a small archive cannot expand to fill
the drive.

## What confines your project

Your source code is visible to the host, because the host's computer runs it.
Chat and Drive encryption does not cover uploaded project source.

The build step and the running project are transient systemd user services.
Inside one, your project sees its own source folder, its own data folder and its
runtime; the rest of the filesystem is read-only, the host's home folder is
replaced by an empty one, other processes are invisible, and cgroups enforce the
memory and CPU limits. It cannot reach the platform database.

Before using the box, Stratus checks that it really works. On Ubuntu 23.10 and
later, AppArmor can block it; the project then still runs with its memory and
CPU limits, its log and the dashboard say so, and the one-time setup
(`./stratus.sh setup`) applies the fix. If the host laptop cannot run user
services at all, enable them with:

```bash
sudo loginctl enable-linger $USER
```

## Results

An approved project moves through Queued, Building, Starting and Health check
to Running. Stratus waits until the project opens its port and its home page
answers without a server error, so you only ever receive a link that works.
If something fails, you get one plain sentence first — for example a syntax
error with its file and line — and the log details below it.
