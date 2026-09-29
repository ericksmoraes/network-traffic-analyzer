from collections import Counter


class TrafficStatistics:
    """
    Responsável por manter as estatísticas da captura atual.

    As informações são mantidas em memória durante a execução
    e apresentadas ao final da captura.
    """

    def __init__(self):

        # Quantidade total de pacotes capturados.
        self.total_packets = 0

        # Soma do tamanho de todos os pacotes capturados.
        self.total_bytes = 0

        # Contagem de pacotes agrupados por protocolo.
        #
        # Exemplo:
        # {
        #     "TCP": 150,
        #     "UDP": 80,
        #     "ICMP": 5
        # }
        self.protocols = Counter()

        # Volume de bytes enviado por cada IP de origem.
        self.source_ips = Counter()

        # Volume de bytes recebido por cada IP de destino.
        self.destination_ips = Counter()

    def process_packet(self, packet):
        """
        Processa um pacote capturado e atualiza as estatísticas.
        """

        # Incrementa a quantidade total de pacotes.
        self.total_packets += 1

        # len(packet) representa o tamanho do pacote capturado.
        packet_size = len(packet)

        self.total_bytes += packet_size

        # Por padrão, pacotes que não forem identificados
        # serão classificados como OTHER.
        protocol = "OTHER"

        # A ordem permite identificar os protocolos mais
        # relevantes para o escopo atual do projeto.
        if packet.haslayer("TCP"):
            protocol = "TCP"

        elif packet.haslayer("UDP"):
            protocol = "UDP"

        elif packet.haslayer("ICMP"):
            protocol = "ICMP"

        elif packet.haslayer("ARP"):
            protocol = "ARP"

        self.protocols[protocol] += 1

        # Para estatísticas de IP, analisamos somente pacotes
        # que possuem uma camada IPv4.
        if packet.haslayer("IP"):

            source = packet["IP"].src
            destination = packet["IP"].dst

            # O projeto considera volume de tráfego em bytes,
            # e não somente quantidade de pacotes.
            self.source_ips[source] += packet_size
            self.destination_ips[destination] += packet_size

    def display(self):
        """
        Exibe o resumo da captura no terminal.
        """

        print("\n")
        print("=" * 50)
        print("         TRAFFIC STATISTICS")
        print("=" * 50)

        print(
            f"Total de pacotes: "
            f"{self.total_packets}"
        )

        print(
            f"Total de bytes: "
            f"{self.total_bytes:,}"
        )

        print("\n--- PACOTES POR PROTOCOLO ---")

        # most_common() ordena os protocolos do maior
        # para o menor número de ocorrências.
        for protocol, count in self.protocols.most_common():

            print(
                f"{protocol:<10} "
                f"{count:>10,}"
            )

        print("\n--- TOP 5 IPs DE ORIGEM (BYTES) ---")

        # Apresenta os cinco IPs que mais transmitiram dados.
        for ip, total in self.source_ips.most_common(5):

            print(
                f"{ip:<20} "
                f"{total:>12,} bytes"
            )

        print("\n--- TOP 5 IPs DE DESTINO (BYTES) ---")

        # Apresenta os cinco IPs que mais receberam dados.
        for ip, total in self.destination_ips.most_common(5):

            print(
                f"{ip:<20} "
                f"{total:>12,} bytes"
            )

        print("=" * 50)
