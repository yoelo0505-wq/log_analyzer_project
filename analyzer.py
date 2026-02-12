from reader import *
from config import *

def suspects_ip():
    list_log = load_logs()
    outerip_list =[line[1] for line in outerip_source()]
    senstaive_plist = [line[1] for line in sensative_ports()]
    big_logs_list = [line[1]for line in big_size_logs()]
    sourceip_list =[line[1] for line in list_log]
    nightip_list = [line[1] for line in time_check()]
    suspects_ip_dict = {}
    
    for line in set(sourceip_list):
        if line not in suspects_ip_dict:
            suspects_ip_dict[line] = []
        if line in outerip_list:
            suspects_ip_dict[line].append("EXTERNAL_PACKET")
        if line in senstaive_plist:
            suspects_ip_dict[line].append("SESATIVE_PORT")
        if line in big_logs_list:
            suspects_ip_dict[line].append("LARGE_PACKET")
        if line in nightip_list:
            suspects_ip_dict[line].append("NIGHT_ACTIVITY")
        
    return suspects_ip_dict

def serious_suspects():
    suspects_ip_dict = suspects_ip()
    serious_suspects_dict = {ip: value for ip ,value in suspects_ip_dict.items() if len(value)>=2}
    return serious_suspects_dict
        
       


