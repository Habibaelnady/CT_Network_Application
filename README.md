PYTHON TCP CHAT + FILE SHARING APP
Communication Technology - Final Project
Only Python standard library is used (socket, threading, hashlib, logging...).

FILES
  server.py                       Server: accepts clients (one thread each), commands, files, logging
  client.py                       CLI client: sends commands, uploads/downloads files
  protocol.py                     Message building/parsing/validation, SHA-256 helper, line/bytes reader
  config.py                       Shared settings (host, port, chunk size, folders)
  server_files/                   Files stored on the server (clients can list/download them)
  server_files/sample_upload.txt  A sample file you can use to test UPLOAD and DOWNLOAD
  downloads/                      Files downloaded by clients are saved here
  server.log                      Created automatically by the server (all events)

HOW TO RUN
1) Start the server (on the server PC):
       python server.py
   It prints the IP and port clients should use (default port 5000).

2) Start clients (3 or more terminals / other PCs on the same network):
       python client.py                 (same PC: connects to 127.0.0.1)
       python client.py 192.168.1.20    (other PC: use the server IP)
   Make sure the firewall allows port 5000 on the server PC.

COMMANDS (format: COMMAND|ARG1|ARG2)
  LOGIN|name              Register a username (duplicates are rejected)
  MSG|text                Public message to everybody
  PRIVATE|name|text       Private message to one user
  USERS                   List online users
  LIST_FILES              List files on the server
  UPLOAD|path/to/file     Upload a file to server_files/ (SHA-256 verified)
  DOWNLOAD|filename       Download a file into downloads/ (SHA-256 verified)
  RUN|TIME                Approved server commands: TIME, HOSTNAME,
  RUN|HOSTNAME            SERVER_INFO, LIST_FILES (anything else is rejected)
  HELP                    Show command list
  LOGOUT                  Disconnect cleanly

FILE TRANSFER + SHA-256
  - The sender calculates SHA-256 first and sends it with the file info:
        UPLOAD|filename|size|sha256   or   FILE|filename|size|sha256
  - The file bytes are sent in chunks (4096 bytes).
  - The receiver saves the file, calculates SHA-256 again and compares.
  - Match    -> FILE_OK    (both hashes are printed, transfer complete)
  - Mismatch -> FILE_ERROR (integrity error, bad file is deleted)

SAFETY
  No remote shell. The server only runs the fixed allow-list of RUN commands.
  Filenames with / or \ are rejected, so files stay inside server_files/.

DEMO STEPS
  1. Start server.py (shows IP/port).
  2. Open 3 clients and LOGIN as ali, sara, omar. Try LOGIN|ali again (rejected).
  3. USERS, LIST_FILES, MSG|hello, PRIVATE|sara|hi
  4. UPLOAD|server_files/sample_upload.txt  then  DOWNLOAD|sample_upload.txt (hashes match)
  5. RUN|TIME, RUN|HOSTNAME, RUN|SERVER_INFO
  6. Errors: RUN|delete, DOWNLOAD|missing.txt, a wrong command
  7. Open server.log to show all events.