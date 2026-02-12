from reader import *

def port_protocol():
    list_logs = load_logs()
    port_protocol_dict = {line[3]: line[4] for line in list_logs}
    
    return port_protocol_dict