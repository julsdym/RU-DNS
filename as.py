import socket, sys

# TODO: Add any helper functions if you need

# `as` is a keyword, so this function is called a_s
def a_s(rudns_port):
    log_file = open('asresponses.txt', 'w')
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(('', int(rudns_port)))
    server_socket.listen(5)
    database = {}
    with open('asdatabase.txt', 'r') as f:
        for line in f:
            parts = line.strip().split()
            domain, ip = parts
            database[domain.lower()] = ip
    try:
        while True: 
            client_socket, addr = server_socket.accept()
            try:
                while True:  
                    data = client_socket.recv(1024).decode().strip()
                    if not data:
                        break
                    parts = data.split()
                    domain = parts[1].lower()
                    identification = parts[2]
                    if domain in database:
                        response = f"1 {domain} {database[domain]} {identification} aa"
                    else:
                        response = f"1 {domain} 0.0.0.0 {identification} nx"
                    log_file.write(response + '\n')
                    log_file.flush()
                    client_socket.send(response.encode())
            except Exception as e:
                print(f"[AS] Error handling client: {e}")
            finally:
                client_socket.close()
    except KeyboardInterrupt:
        print("\n[AS] Server shutting down.")
    finally:
        log_file.close()
        server_socket.close()
    
if __name__ == '__main__':
    args = sys.argv
    a_s(args[1])