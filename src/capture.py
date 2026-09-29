import time
import platform
import socket

from scapy.all import (
    sniff,
    IP,
    TCP,
    UDP,
    ICMP,
    ARP
)

from traffic_statistics import TrafficStatistics
from database import TrafficDatabase


def get_available_interfaces():
    """
    Retorna as interfaces de rede disponíveis.

    O tratamento é separado entre Windows e Linux porque
    o Scapy utiliza mecanismos diferentes para identificar
    as interfaces de captura em cada sistema operacional.
    """

    import psutil

    adapters = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    result = []

    # ---------------------------------------------------------
    # WINDOWS
    # ---------------------------------------------------------
    if platform.system() == "Windows":

        # Importamos o módulo Windows somente quando estamos
        # realmente executando no Windows.
        #
        # Isso é importante para permitir que o mesmo código
        # seja executado em um container Linux.
        from scapy.arch.windows import get_windows_if_list

        windows_interfaces = get_windows_if_list()

        for item in windows_interfaces:

            name = item.get("name", "")
            guid = item.get("guid", "")

            if not name or not guid:
                continue

            # Ignora interfaces que não estão ativas.
            if name not in stats or not stats[name].isup:
                continue

            # Obtém os endereços IPv4 associados à interface.
            ipv4 = [
                addr.address
                for addr in adapters.get(name, [])
                if addr.family == socket.AF_INET
            ]

            if not ipv4:
                continue

            # No Windows, o Npcap utiliza o caminho NPF
            # para identificar a interface de captura.
            capture_path = f"\\Device\\NPF_{guid}"

            result.append({
                "name": name,
                "ipv4": ipv4,
                "capture_path": capture_path,
                "description": item.get(
                    "description",
                    ""
                )
            })

    # ---------------------------------------------------------
    # LINUX
    # ---------------------------------------------------------
    else:

        # No Linux, os nomes das interfaces normalmente são
        # diretamente utilizáveis pelo Scapy, por exemplo:
        #
        # eth0
        # ens33
        # wlan0
        #
        # Por isso não precisamos utilizar get_windows_if_list().
        for name, addresses in adapters.items():

            if name not in stats or not stats[name].isup:
                continue

            ipv4 = [
                addr.address
                for addr in addresses
                if addr.family == socket.AF_INET
            ]

            if not ipv4:
                continue

            result.append({
                "name": name,
                "ipv4": ipv4,
                "capture_path": name,
                "description": "Linux network interface"
            })

    return result


def list_interfaces():
    """
    Exibe no terminal as interfaces disponíveis.
    """

    interfaces = get_available_interfaces()

    print("\n=== INTERFACES DE REDE ATIVAS ===\n")

    for index, interface in enumerate(
        interfaces,
        start=1
    ):

        print(
            f"[{index}] "
            f"{interface['name']}"
        )

        print(
            f"    IP: "
            f"{', '.join(interface['ipv4'])}"
        )

        print(
            f"    Descrição: "
            f"{interface['description']}"
        )

        print(
            f"    Captura: "
            f"{interface['capture_path']}"
        )

        print()

    return interfaces


def select_interface():
    """
    Permite ao usuário selecionar uma interface
    através de um menu interativo.
    """

    interfaces = list_interfaces()

    if not interfaces:

        print(
            "[ERRO] Nenhuma interface ativa encontrada."
        )

        return None

    while True:

        try:

            choice = input(
                "Selecione a interface (número): "
            ).strip()

            index = int(choice) - 1

            if 0 <= index < len(interfaces):

                selected = interfaces[index]

                print(
                    f"\n[+] Interface selecionada: "
                    f"{selected['name']}"
                )

                return selected["capture_path"]

            print("[!] Opção inválida.")

        except ValueError:

            print(
                "[!] Digite um número válido."
            )

        except KeyboardInterrupt:

            print(
                "\n[!] Seleção cancelada."
            )

            return None


def capture_packets(
    interface,
    bpf_filter=None,
    packet_count=0
):
    """
    Captura os pacotes e encaminha os dados para:

    1. Módulo de estatísticas;
    2. Banco de dados;
    3. Saída do terminal.
    """

    # Cria o objeto responsável por manter as estatísticas
    # da captura atual.
    statistics = TrafficStatistics()

    # Inicializa o banco SQLite.
    database = TrafficDatabase()

    # Utilizado para calcular a taxa aproximada
    # de pacotes por segundo.
    start_time = time.time()

    print("\n======================================")
    print("      NETWORK TRAFFIC ANALYZER")
    print("======================================")

    print(
        f"Interface: "
        f"{interface}"
    )

    print(
        f"Filtro: "
        f"{bpf_filter or 'Sem filtro'}"
    )

    print(
        "Pressione CTRL+C para interromper."
    )

    print("======================================\n")

    def process_packet(packet):
        """
        Função executada pelo Scapy para cada pacote capturado.
        """

        # Primeiro enviamos o pacote para o módulo de
        # estatísticas.
        statistics.process_packet(packet)

        protocol = "OTHER"

        source = "-"
        destination = "-"

        source_port = None
        destination_port = None

        # -----------------------------------------------------
        # IPv4
        # -----------------------------------------------------
        if IP in packet:

            source = packet[IP].src
            destination = packet[IP].dst

            # TCP possui portas de origem e destino.
            if TCP in packet:

                protocol = "TCP"

                source_port = packet[TCP].sport
                destination_port = packet[TCP].dport

            # UDP também possui portas de origem e destino.
            elif UDP in packet:

                protocol = "UDP"

                source_port = packet[UDP].sport
                destination_port = packet[UDP].dport

            # ICMP não possui portas TCP/UDP.
            elif ICMP in packet:

                protocol = "ICMP"

        # ARP não possui IP/porta da mesma maneira
        # que TCP/UDP, portanto é tratado separadamente.
        elif ARP in packet:

            protocol = "ARP"

        # -----------------------------------------------------
        # Persistência
        # -----------------------------------------------------

        # Armazena somente os metadados relevantes do pacote.
        #
        # O conteúdo bruto não é persistido nesta versão
        # para evitar crescimento excessivo do banco.
        database.insert_packet(
            protocol=protocol,
            source_ip=source,
            destination_ip=destination,
            source_port=source_port,
            destination_port=destination_port,
            packet_size=len(packet)
        )

        # Calcula uma taxa aproximada de pacotes por segundo.
        elapsed = max(
            time.time() - start_time,
            0.001
        )

        rate = (
            statistics.total_packets /
            elapsed
        )

        # Exibe informações resumidas em tempo real.
        print(
            f"[{statistics.total_packets:06d}] "
            f"{protocol:<5} "
            f"{source}:{source_port or ''} -> "
            f"{destination}:{destination_port or ''} | "
            f"{len(packet)} bytes | "
            f"{rate:.1f} pkt/s",
            flush=True
        )

    try:

        # O Scapy inicia a captura.
        #
        # iface:
        #     Interface escolhida.
        #
        # filter:
        #     Filtro BPF opcional.
        #
        # prn:
        #     Função executada para cada pacote.
        #
        # count:
        #     Quantidade de pacotes.
        #
        # store=False:
        #     Evita que o Scapy mantenha todos os pacotes
        #     em memória, reduzindo o consumo de RAM.
        sniff(
            iface=interface,
            filter=bpf_filter,
            prn=process_packet,
            count=packet_count,
            store=False
        )

    except KeyboardInterrupt:

        # Permite encerrar a captura utilizando CTRL+C
        # sem apresentar um traceback desnecessário.
        print(
            "\n\n[!] Captura interrompida."
        )

    except Exception as error:

        # Captura erros inesperados da biblioteca ou
        # problemas relacionados à interface.
        print(
            f"\n[ERRO] Falha na captura: {error}"
        )

    finally:

        # Garante que a conexão com o banco seja fechada
        # mesmo quando ocorre uma interrupção ou erro.
        database.close()

        # Ao finalizar, apresenta o resumo da captura.
        statistics.display()

