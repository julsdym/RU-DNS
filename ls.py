import socket
import sys




def forward_query(query, hostname, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(5)  
            s.connect((hostname, int(port)))
            s.sendall(query.encode())
            response = s.recv(1024).decode().strip()
            return response
    except socket.timeout:
        return None
    except ConnectionRefusedError:
        return None
    except Exception as e:
        return None




def write_cache_to_file(cache):
    with open("cache.txt", "w") as f:
        for domain_lower, info in cache.items():
            f.write(f"{info['domain']} {info['ip']} {info['count']}\n")




def write_responses_to_file(responses_log):
    with open("lsresponses.txt", "w") as f:
        for resp in responses_log:
            f.write(resp + "\n")




def ls(rudns_port):
    rudns_port = int(rudns_port)
    open("lsresponses.txt", "w").close()  
    open("cache.txt", "w").close()  
    try:
        with open("lsdatabase.txt", "r") as f:
            lines = [line.strip() for line in f.readlines()]
            tld1 = lines[0].lower()
            tld2 = lines[1].lower()
            rs_host = lines[2]
            ts1_host = lines[3]
            ts2_host = lines[4]
            as_host = lines[5]
    except Exception as e:
        return
   
    cache = {}
    responses_log = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", rudns_port))
        sock.listen(10)
    except Exception as e:
        return
   
    try:
        while True:
            conn, addr = sock.accept()
            try:
                data = conn.recv(1024).decode().strip()
                if not data:
                    conn.close()
                    continue
               
                parts = data.split()
                if len(parts) != 3:
                    conn.close()
                    continue
               
                msg_type = parts[0]
                domain = parts[1] 
                original_identification = parts[2]
                domain_lower = domain.lower()  
               
                if msg_type == "0":
                    response = None
                    if domain_lower in cache and cache[domain_lower]['count'] > 3:
                        cached_domain = cache[domain_lower]['domain']  
                        ip = cache[domain_lower]['ip']
                        cache[domain_lower]['count'] += 1
                        response = f"1 {cached_domain} {ip} {original_identification} aa"
                   
                    else:
                        rs_response = forward_query(data, rs_host, rudns_port)
                        if rs_response:
                            rs_parts = rs_response.split()
                            if len(rs_parts) != 5:
                                response = f"1 {domain} 0.0.0.0 {original_identification} nx"
                            else:
                                resp_flag = rs_parts[4]
                               
                                if resp_flag == "ns":
                                    server_hostname = rs_parts[2]  
                                    if server_hostname.lower() == ts1_host.lower():
                                        response = forward_query(data, ts1_host, rudns_port)
                                    elif server_hostname.lower() == ts2_host.lower():
                                        response = forward_query(data, ts2_host, rudns_port)
                                    elif server_hostname.lower() == as_host.lower():
                                        response = forward_query(data, as_host, rudns_port)
                                    else:
                                        response = f"1 {domain} 0.0.0.0 {original_identification} nx"
                                elif resp_flag == "aa" or resp_flag == "nx":
                                    rs_parts[3] = original_identification
                                    response = " ".join(rs_parts)
                               
                                else:
                                    response = f"1 {domain} 0.0.0.0 {original_identification} nx"
                           
                            if response and response.endswith(" aa"):
                                resp_parts = response.split()
                                if len(resp_parts) == 5:
                                    resp_domain = resp_parts[1]
                                    resp_domain_lower = resp_domain.lower()
                                    ip = resp_parts[2]
                                   
                                    if resp_domain_lower in cache:
                                        cache[resp_domain_lower]['count'] += 1
                                    else:
                                        cache[resp_domain_lower] = {'domain': resp_domain, 'ip': ip, 'count': 1}
                                    resp_parts[3] = original_identification
                                    response = " ".join(resp_parts)
                        if not response:
                            response = f"1 {domain} 0.0.0.0 {original_identification} nx"
                    conn.sendall(response.encode())
                    responses_log.append(response)
                    write_responses_to_file(responses_log)
                    write_cache_to_file(cache)
                   
            except Exception as e:
                pass
            finally:
                conn.close()
               
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        write_responses_to_file(responses_log)
        write_cache_to_file(cache)




if __name__ == "__main__":
    args = sys.argv
    ls(args[1])

