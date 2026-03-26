import socket
import sys

def client(ls_hostname, rudns_port):
    open("resolved.txt", "w").close() 

    try:
        with open('hostnames.txt', 'r') as f:
            hostnames = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        sys.exit(1)

    responses = []
    identification = 1
    
    for hostname in hostnames:
        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.connect((ls_hostname, int(rudns_port)))
            query = f"0 {hostname} {identification}"
            client_socket.sendall(query.encode())
            response = client_socket.recv(1024).decode().strip()
            responses.append(response)
            client_socket.close()
            
        except Exception as e:
            responses.append(f"1 {hostname} 0.0.0.0 {identification} nx")
        
        identification += 1
    try:
        with open('resolved.txt', 'w') as f:
            for r in responses:
                f.write(r + '\n')
    except Exception as e:
        pass

if __name__ == '__main__':
    args = sys.argv
    client(args[1], args[2])
