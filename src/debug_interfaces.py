
from scapy.arch.windows import get_windows_if_list
from pprint import pprint

interfaces = get_windows_if_list()

print("\n=== INFORMAÇÕES DO SCAPY ===\n")

for index, interface in enumerate(interfaces, start=1):
    print(f"\n--- Interface {index} ---")
    pprint(interface)