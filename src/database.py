import sqlite3

from pathlib import Path
from datetime import datetime


class TrafficDatabase:
    """
    Responsável pela persistência dos dados capturados.

    O SQLite foi utilizado por ser um banco embarcado,
    não exigir um servidor separado e ser suficiente
    para o MVP do projeto.
    """

    def __init__(self, database_path="data/traffic.db"):

        # Converte o caminho para um objeto Path,
        # facilitando operações com diretórios e arquivos.
        self.database_path = Path(database_path)

        # Garante que o diretório "data" exista.
        # Caso não exista, ele será criado automaticamente.
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        # Abre a conexão com o SQLite.
        #
        # Caso o arquivo ainda não exista, o SQLite
        # cria automaticamente o banco.
        self.connection = sqlite3.connect(
            self.database_path
        )

        # Garante que a estrutura necessária exista
        # antes de começarmos a armazenar os pacotes.
        self.create_table()

    def create_table(self):
        """
        Cria a tabela de pacotes caso ela ainda não exista.
        """

        query = """
        CREATE TABLE IF NOT EXISTS captured_packets (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT NOT NULL,

            protocol TEXT,

            source_ip TEXT,

            destination_ip TEXT,

            source_port INTEGER,

            destination_port INTEGER,

            packet_size INTEGER NOT NULL

        )
        """

        self.connection.execute(query)

        self.connection.commit()

    def insert_packet(
        self,
        protocol,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        packet_size
    ):
        """
        Armazena os metadados de um pacote capturado.

        O pacote bruto não é armazenado nesta versão.
        Isso reduz o crescimento do banco e evita
        armazenar conteúdo potencialmente sensível.
        """

        query = """
        INSERT INTO captured_packets (

            timestamp,
            protocol,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            packet_size

        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """

        # Utilizamos parâmetros separados em vez de
        # concatenar valores diretamente na SQL.
        #
        # Além de deixar o código mais organizado,
        # isso evita problemas de SQL Injection caso
        # futuramente esses valores venham de outras fontes.
        values = (
            datetime.now().isoformat(),
            protocol,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            packet_size
        )

        self.connection.execute(
            query,
            values
        )

        # Confirma a gravação do registro.
        self.connection.commit()

    def close(self):
        """
        Fecha a conexão com o banco de dados.
        """

        self.connection.close()
