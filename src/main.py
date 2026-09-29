import argparse

from capture import (
    list_interfaces,
    select_interface,
    capture_packets
)


def main():
    """
    Ponto de entrada da aplicação.

    Responsável por:
    - Processar os argumentos da linha de comando;
    - Listar interfaces quando solicitado;
    - Selecionar a interface de captura;
    - Iniciar a captura dos pacotes.
    """

    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer"
    )

    # Interface que será utilizada para captura.
    parser.add_argument(
        "-i",
        "--interface",
        help="Interface de rede para captura"
    )

    # Filtro BPF utilizado pelo Scapy/libpcap.
    # Exemplos: tcp, udp, port 53, tcp port 443.
    parser.add_argument(
        "-f",
        "--filter",
        help="Filtro BPF (ex.: tcp, udp, port 53)"
    )

    # Define quantos pacotes serão capturados.
    # 0 significa captura contínua até CTRL+C.
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Quantidade de pacotes (0 = contínuo)"
    )

    # Permite consultar as interfaces sem iniciar uma captura.
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="Lista interfaces disponíveis"
    )

    args = parser.parse_args()

    # Evita que um valor negativo seja utilizado como quantidade
    # de pacotes, pois esse valor não possui significado para a captura.
    if args.count < 0:
        parser.error("--count não pode ser negativo.")

    # Caso o usuário tenha solicitado somente a listagem,
    # encerramos o programa após apresentar as interfaces.
    if args.list_interfaces:
        list_interfaces()
        return

    interface = args.interface

    # Se nenhuma interface foi informada pela linha de comando,
    # apresenta um menu para seleção interativa.
    if not interface:
        interface = select_interface()

    if not interface:
        print("[!] Nenhuma interface selecionada.")
        return

    # Inicia a captura utilizando os parâmetros fornecidos.
    capture_packets(
        interface=interface,
        bpf_filter=args.filter,
        packet_count=args.count
    )


if __name__ == "__main__":
    main()
