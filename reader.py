import csv


#func
def load_logs():
    with open("network_traffic.log" , "r", newline="", encoding="utf-8") as f:
        w = csv.reader(f)
        list_logs = [line for line in w]
    return list_logs

def outerip_source():
    list_logs = load_logs()
    outerip_list = [line for line in list_logs if not line[1].startswith(("192.168", "10"))]
   
    return outerip_list    

def sensative_ports():
    list_logs = load_logs()
    sensative_ports =[line for line in list_logs if line[3] in ["22","23","3389"]]
    return sensative_ports

def big_size_logs():
    list_logs = load_logs()
    big_size_list = filter(lambda line: int(line[-1])>=5000,list_logs)
    
    return list(big_size_list)


def tag_size():
    list_logs = load_logs()
    taged_list = [line+["NORMAL_PACKET"] if int(line[-1])>=5000 else line+["LARGE_PACKET"] for line in list_logs]
    
    return taged_list


def ips_inquiries():
    list_logs = load_logs()
    source_ip_list = [line[1] for line in list_logs]
    dict_ips_inquiries = {ips: source_ip_list.count(ips) for ips in set(source_ip_list)}
    return dict_ips_inquiries

def time_check():
    list_logs = load_logs()
    time_format_list = [t_line[0].split(" ")[1][:2] for t_line in list_logs]
    night_activity_list = []
    for line in list_logs:
        if line[0].split(" ")[1][:2] in ["00","01","02","03","04","05"]:
            night_activity_list.append(line)

    return night_activity_list
  
