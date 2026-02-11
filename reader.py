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
    small_tag = "NORMAL_PACKET"
    big_tag = "LARGE_PACKET"
    taged_list = [line+["NORMAL_PACKET"] if int(line[-1])>=5000 else line+["LARGE_PACKET"] for line in list_logs]
    
    return taged_list
print(tag_size())