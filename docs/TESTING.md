# Linux validation checklist

Run `./stratus.sh test` first; it must report OK before manual testing.

## Interface

1. `./stratus.sh` opens the full-screen first-run screen, not a text prompt.
2. The drive table lists real mounted drives with free space, and warns when the
   selected filesystem is exFAT/NTFS.
3. The host dashboard opens in a terminal window on your desktop
   (GNOME, KDE, XFCE, MATE, Cinnamon or LXQt).
4. On a joining device, the join screen lists the host by name; a wrong password
   shows one inline error and keeps the screen open.
5. In Chat, sending a message keeps the conversation open, clears the composer
   and keeps focus there; a second device's message appears within a second.
6. Unread counts appear next to other conversations in the sidebar.
7. `/file /path/to/something.pdf` attaches, and the object appears in Drive.
8. In Drive, upload/download/rename/delete each leave the table on screen and
   refresh it; errors appear as notifications.
9. Escape goes back exactly one level from every screen.
10. Resize the terminal window: no screen breaks or overlaps.

## Member projects

1. From a second identity, send a folder or `.zip` for each kind: a static
   site, a Flask app, an Express app, a Java program and a project with
   `schema.sql`. Each appears under the host's **Project requests**.
2. **Review** shows the detected runtime, its dependencies (already being
   downloaded) and whether it fits this laptop. Approve it.
3. Each reaches **Running** and its link answers with HTTP 200 (for example
   `curl -I <link>` from another laptop).
4. Send a Go or C++ project: it is refused at once with the reason.
5. Confirm no plaintext in the database:
   `sqlite3 <storage>/platform/stratus.db 'select payload from encrypted_messages limit 1;'`

## Project access

1. Send one project as **Private**, one shared with a chosen friend and one as
   **Public**. In Apps, each member sees only the projects they may open; the
   host sees all of them.
2. Open a project from Apps: the browser goes through a one-time ticket. Open
   the same address directly, without the ticket, and confirm it is refused.
3. Change a project's access with **Apps → Access…** and confirm the change
   applies at once, without restarting the project.

## Discovery, joining and live updates

1. With 3 people on 3 devices, each server appears once on the Join screen with
   its address, machine name and interface; stopping it removes it at once,
   and a server that disappears without a goodbye drops off after 8 s.
2. On a laptop with both Wi-Fi and a LAN cable, put the server on Wi-Fi and
   confirm it cannot be reached through the cable.
3. An open server joins in one click; a locked one asks only for its password.
4. With ufw active, a join that times out explains the firewall;
   `./stratus.sh netcheck` and `./stratus.sh doctor` report ufw as on, and
   `./stratus.sh netcheck --fix` lets members in.
5. A message, upload, friend request or project request appears on the other
   devices at once, and the host's Apps shows each new project request.
6. In Drive, select a friend on the left and upload: the file goes to that
   space ("Uploading to:") and only that friend can open it.

## Confinement

1. Deploy a guest application that tries to read `~/.config/stratus/device.json`
   and confirm it cannot, while its own data directory still works.
2. Check the unit exists while running: `systemctl --user list-units 'stratus-*'`.
3. Stop it from the terminal and confirm the unit is gone.
4. If the host cannot run user services, confirm `runtime.log` says so rather
   than silently running unconfined.

## Platform

1. Clone into a fresh Ubuntu VM and run `./stratus.sh`.
2. Verify loop/CD/boot devices are absent from storage choices.
3. Select an external disk and verify the expected UUID in `config/storage.json`.
4. Confirm the STRATUS icon appears on the Desktop and in the app menu.
5. Join from a second Linux client through discovery.
6. Confirm two devices get distinct stable IDs and per-device folders.
7. Send General/direct/group encrypted messages and inspect SQLite to confirm plaintext is absent.
8. Upload private/public/direct/group files and confirm ciphertext is stored.
9. Download on an authorized device; verify unauthorized devices cannot list/decrypt the object.
10. Choose the Medium preset, send a project from a second laptop, approve it on the host, and verify the CPU/RAM/data limits.
11. Stop and restart the server and confirm its projects are recorded as stopped, not failed.
12. Unmount the configured external disk and confirm startup refuses the UUID mismatch/missing mount.
