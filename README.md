PYTHON TCP CHAT + FILE SHARING APP
Communication Technology - Final Project
Only Python standard library is used (Python 3.10+: socket, threading, hashlib, logging, pathlib...).

FILES
  server.py                       Server: accepts clients (one thread each), commands, files, logging
  client.py                       CLI client: sends commands, uploads/downloads files
  protocol.py                     Message building/parsing/validation, SHA-256 helper, line/bytes reader
  security.py                     Input validation, path-traversal protection, size limits, SHA-256 verification
  config.py                       Shared settings (host, port, chunk size, folders, security limits)
  test_cases.py                   Unit tests for security.py (python -m unittest test_cases -v)
  server_files/                   Files stored on the server (clients can list/download them)
  server_files/sample_upload.txt  A sample file you can use to test UPLOAD and DOWNLOAD
  downloads/                      Files downloaded by clients are saved here
  server.log                      Created automatically by the server (all events)
  security.log                    Created automatically by the server (security rejections & integrity checks)

HOW TO RUN
1) On the server PC (one-time Windows Firewall setup, in PowerShell as Administrator):
       New-NetFirewallRule -DisplayName "CT Network App Port 5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow

2) Start the server (on the server PC):
       python server.py
   It listens on 0.0.0.0:5000 and prints the IP/port. (You can also check the IPv4 address with `ipconfig`.)

3) Start clients (3 or more terminals / other PCs on the same Wi-Fi or mobile hotspot):
       python client.py                 (same PC: connects to 127.0.0.1)
       python client.py 192.168.1.20    (other PC: replace with the server PC's IPv4 address)

COMMANDS (format: COMMAND|ARG1|ARG2)
  LOGIN|name              Register a username (3-20 English letters/digits/underscore; duplicates rejected)
  MSG|text                Public message to everybody
  PRIVATE|name|text       Private message to one user
  USERS                   List online users
  LIST_FILES              List files on the server
  UPLOAD|path/to/file     Upload a file to server_files/ (SHA-256 verified, max 50 MB, allowed types only)
  DOWNLOAD|filename       Download a file into downloads/ (SHA-256 verified)
  RUN|TIME                Approved server commands: TIME, HOSTNAME,
  RUN|HOSTNAME            SERVER_INFO, LIST_FILES (anything else is rejected)
  HELP                    Show command list
  LOGOUT                  Disconnect cleanly
  (Tip: send multiple commands on one line with &&, e.g. MSG|hello && PRIVATE|sara|hi)

FILE TRANSFER + SHA-256
  - The sender calculates SHA-256 in chunks first and sends it with the file metadata:
        UPLOAD|filename|size|sha256   or   FILE|filename|size|sha256
  - The file bytes are sent in chunks (4096 bytes) into a temporary .part file.
  - The receiver recalculates SHA-256 and compares before finalizing the file.
  - Match    -> FILE_OK    (both hashes are printed, transfer complete)
  - Mismatch -> FILE_ERROR (integrity error, temporary file is deleted)

SAFETY & VALIDATION
  - No remote shell. The server only runs the fixed allow-list of RUN commands.
  - Filenames with /, \, .., Windows reserved names, or disallowed extensions are rejected.
  - Resolved paths are verified to stay strictly inside server_files/.
  - Upload byte counts are enforced against both declared size and MAX_FILE_SIZE (50 MB).

DEMO STEPS
  1. Start server.py (shows IP/port).
  2. Open 3 clients and LOGIN as ali, sara, omar. Try LOGIN|ali again (rejected).
  3. USERS, LIST_FILES, MSG|hello, PRIVATE|sara|hi
  4. UPLOAD|server_files/sample_upload.txt  then  DOWNLOAD|sample_upload.txt (hashes match)
  5. RUN|TIME, RUN|HOSTNAME, RUN|SERVER_INFO
  6. Errors: RUN|delete, DOWNLOAD|missing.txt, DOWNLOAD|../server.py, a wrong command
  7. Open server.log and security.log to show all recorded events.

UNIT TESTS
  Run from the project folder:
       python -m unittest test_cases -v