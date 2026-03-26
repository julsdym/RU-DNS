import socket, sys

def load_database(filename):
    db = {}
    with open(filename, 'r') as f:
        for line in f:
            parts = line.strip().split()
            domain = parts[0]
            value = parts[1]
            db[domain.lower()] = (domain, value)
    return db

def get_tld(domain):
    return domain.split('.')[-1]

def parse_query(query):
    parts = query.split()
    msg_type = parts[0]
    domain = parts[1]
    identification = parts[2]
    return msg_type, domain, identification

def lookup_in_db(db, domain):
    domain_lower = domain.lower()
    return db[domain_lower]


def load_tld_info(lsdb_file):
    with open(lsdb_file, 'r') as f:
        lines = [line.strip() for line in f.readlines()]
        ts1_tld = lines[0]
        ts2_tld = lines[1]
        rs_hostname = lines[2]
        ts1_hostname = lines[3]
        ts2_hostname = lines[4]
        as_hostname = lines[5]
        return {
            ts1_tld: ts1_hostname,
            ts2_tld: ts2_hostname,
            'rs': rs_hostname,
            'as': as_hostname
        }

def is_tld_mapping(value):
    parts = value.split('.')
    return len(parts) >= 2 and not all(p.isdigit() for p in parts)

def create_response(domain, value, identification, flag, stored_domain):
    return f"1 {stored_domain} {value} {identification} {flag}"

def r_s(rudns_port):
    rudns_port = int(rudns_port)
    db = load_database("rsdatabase.txt")
    hostnames = load_tld_info("lsdatabase.txt") #host names for each server
    responses_log = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", rudns_port))
        sock.listen(1)
        conn, addr = sock.accept()
        with conn:
            query = conn.recv(1024).decode().strip()
            msg_type, domain, identification = parse_query(query)
            
            if msg_type == "0":
                domain = domain.lower()
                if domain in db:
                    stored_domain, ip = db[domain] 
                    response = create_response(domain, ip, identification, "aa", stored_domain)
                elif get_tld(domain) in hostnames:
                    tld = get_tld(domain)
                    value = hostnames[tld]
                    response = f"0 {domain} {value} {identification} ns"
                else:
                        response = create_response(domain, "0.0.0.0", identification, "nx", domain)
                
                responses_log.append(response)
                conn.sendall(response.encode())
                with open("rsresponses.txt", "w") as f:
                    for resp in responses_log:
                        f.write(resp + "\n")
if __name__ == "__main__":
    args = sys.argv
    r_s(args[1])

