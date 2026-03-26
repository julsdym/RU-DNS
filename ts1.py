import socket
import sys

def load_database(filename):
    db = {}
    with open(filename, 'r') as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) >= 2:
                domain = parts[0]
                ip = parts[1]
                db[domain.lower()] = (domain, ip)
    return db

def parse_query(query):
    parts = query.split()
    msg_type = parts[0]
    domain = parts[1]
    identification = parts[2]
    return msg_type, domain, identification

def lookup_domain(db, domain):
    domain_lower = domain.lower()
    if domain_lower in db:
        return db[domain_lower]
    return None, None

def create_response(domain, ip, identification, flag, stored_domain):
    return f"1 {stored_domain} {ip} {identification} {flag}"

def ts1(rudns_port):
    open("ts1responses.txt", "w").close()  # clears file

    rudns_port = int(rudns_port)
    db = load_database("ts1database.txt")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", rudns_port))
        sock.listen(10)  
        responses_log = []

        while True:
            conn, addr = sock.accept()
            with conn: 
                query = conn.recv(1024).decode().strip()
                if not query:
                    continue
                msg_type, domain, identification = parse_query(query)
                if msg_type == "0":
                    stored_domain, ip = lookup_domain(db, domain)
                    if stored_domain:
                        response = create_response(domain, ip, identification, "aa", stored_domain)
                    else:
                        response = create_response(domain, "0.0.0.0", identification, "nx", domain)

                    responses_log.append(response)
                    conn.sendall(response.encode())
                    with open("ts1responses.txt", "w") as f:
                        for resp in responses_log:
                            f.write(resp + "\n")

if __name__ == '__main__':
    args = sys.argv
    ts1(args[1])