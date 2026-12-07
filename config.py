import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
 
HOST = "0.0.0.0"     
SERVER_HOST = "127.0.0.1" 
PORT = 5000

ENCODING = "utf-8"
RECV_SIZE = 4096       
FILE_CHUNK_SIZE = 4096    
HASH_CHUNK_SIZE = 4096     
#Mazen
#Add or adjust any /validation limits here(MAX_FILE_SIZE, max username length, max line/message length)
MAX_FILE_SIZE = 100 * 1024 * 1024  


SERVER_FILES_DIR = os.path.join(BASE_DIR, "server_files")
DOWNLOAD_DIR = os.path.join(BASE_DIR, "downloads")
LOG_FILE = os.path.join(BASE_DIR, "server.log")
