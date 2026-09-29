# Network Traffic Analyzer

## 1. Visão geral

O **Network Traffic Analyzer** é uma aplicação desenvolvida em Python para capturar e analisar tráfego de rede.

A aplicação possui as seguintes funcionalidades:

- Captura de pacotes de rede;
- Aplicação de filtros BPF;
- Identificação básica de protocolos;
- Contagem total de pacotes;
- Soma do volume total em bytes;
- Estatísticas por protocolo;
- Top 5 IPs de origem por volume de tráfego;
- Top 5 IPs de destino por volume de tráfego;
- Armazenamento dos metadados dos pacotes em banco SQLite;
- Execução local no Windows;
- Preparação para execução em Linux via Docker.

---

## 2. Tecnologias utilizadas

| Tecnologia | Finalidade |
|---|---|
| Python 3.12+ | Linguagem principal |
| Scapy | Captura e análise de pacotes |
| Psutil | Consulta das interfaces de rede |
| SQLite | Persistência dos dados capturados |
| Docker | Empacotamento e execução isolada |
| Npcap | Captura de pacotes no Windows |

### Justificativa

O Python foi escolhido por possuir bibliotecas maduras para segurança e análise de redes.

O Scapy permite capturar e inspecionar pacotes sem a necessidade de implementar manualmente os protocolos de rede.

O SQLite foi escolhido para o MVP porque não exige um servidor de banco de dados separado, possui configuração simples e é suficiente para testes e capturas de menor escala.

O Docker foi incluído para facilitar a padronização do ambiente de execução, principalmente em Linux.

---

## 3. Estrutura do projeto

```text
network-traffic-analyzer/
├── data/
│   └── traffic.db
├── src/
│   ├── main.py
│   ├── capture.py
│   ├── traffic_statistics.py
│   └── database.py
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
└── README.md
```

### Responsabilidade dos arquivos

- `main.py`: ponto de entrada e processamento dos argumentos da linha de comando.
- `capture.py`: seleção de interfaces, captura dos pacotes e integração dos módulos.
- `traffic_statistics.py`: processamento das estatísticas de tráfego.
- `database.py`: criação do banco e persistência dos metadados.
- `Dockerfile`: definição da imagem da aplicação.
- `docker-compose.yml`: configuração da execução via Docker Compose.

---

## 4. Requisitos

### Execução no Windows

- Windows 10 ou superior;
- Python 3.12 ou superior;
- Npcap instalado;
- Permissões administrativas, quando necessárias;
- Ambiente virtual Python recomendado.

### Execução no Linux

- Python 3.12 ou superior;
- `libpcap`;
- Permissões suficientes para captura de pacotes;
- Docker, caso a aplicação seja executada em container.

---

## 5. Instalação local no Windows

### 5.1 Criar o ambiente virtual

Na raiz do projeto:

```powershell
python -m venv .venv
```

### 5.2 Ativar o ambiente virtual

```powershell
.venv\Scripts\Activate.ps1
```

### 5.3 Instalar as dependências

```powershell
pip install -r requirements.txt
```

Exemplo de conteúdo do arquivo `requirements.txt`:

```text
scapy
psutil
```

### 5.4 Instalar o Npcap

O Scapy utiliza o Npcap para realizar a captura de pacotes no Windows.

Durante a instalação, recomenda-se habilitar a opção de compatibilidade com a API WinPcap, quando disponível.

---

## 6. Execução da aplicação

### 6.1 Executar com seleção interativa

```powershell
python src/main.py
```

A aplicação exibirá as interfaces disponíveis e solicitará a seleção pelo número.

### 6.2 Listar interfaces

```powershell
python src/main.py --list-interfaces
```

### 6.3 Informar uma interface diretamente

```powershell
python src/main.py --interface "\\Device\\NPF_{GUID}"
```

O valor da interface deve ser obtido pela listagem apresentada pela aplicação.

### 6.4 Capturar uma quantidade específica de pacotes

```powershell
python src/main.py --count 100
```

### 6.5 Capturar continuamente

```powershell
python src/main.py --count 0
```

A captura pode ser interrompida com:

```text
CTRL+C
```

### 6.6 Aplicar filtros BPF

Capturar somente TCP:

```powershell
python src/main.py --filter "tcp"
```

Capturar somente UDP:

```powershell
python src/main.py --filter "udp"
```

Capturar tráfego DNS:

```powershell
python src/main.py --filter "port 53"
```

Capturar somente tráfego TCP na porta 443:

```powershell
python src/main.py --filter "tcp port 443"
```

Combinar filtro e quantidade:

```powershell
python src/main.py --filter "tcp" --count 100
```

---

## 7. Banco de dados

O banco é criado automaticamente no caminho:

```text
data/traffic.db
```

A pasta `data` é criada automaticamente pelo módulo `database.py`.

### 7.1 Schema da tabela

Tabela principal:

```sql
CREATE TABLE IF NOT EXISTS captured_packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    protocol TEXT,
    source_ip TEXT,
    destination_ip TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    packet_size INTEGER NOT NULL
);
```

### 7.2 Descrição das colunas

| Coluna | Tipo | Descrição |
|---|---|---|
| `id` | INTEGER | Identificador único do registro |
| `timestamp` | TEXT | Data e hora da captura |
| `protocol` | TEXT | Protocolo identificado |
| `source_ip` | TEXT | IP de origem |
| `destination_ip` | TEXT | IP de destino |
| `source_port` | INTEGER | Porta de origem, quando aplicável |
| `destination_port` | INTEGER | Porta de destino, quando aplicável |
| `packet_size` | INTEGER | Tamanho do pacote em bytes |

### Justificativa do schema

O schema foi mantido simples para atender ao escopo inicial do desafio.

Os dados de origem e destino são armazenados separadamente para facilitar consultas e agregações, como:

- IPs que mais enviaram dados;
- IPs que mais receberam dados;
- Protocolos mais utilizados;
- Volume de tráfego por período.

As portas são opcionais porque nem todos os protocolos possuem portas TCP ou UDP.

O pacote bruto não é armazenado nesta versão para evitar crescimento excessivo do banco e reduzir a exposição de conteúdo potencialmente sensível.

---

## 8. Estatísticas coletadas

A classe `TrafficStatistics` mantém os seguintes dados em memória:

- Quantidade total de pacotes;
- Quantidade total de bytes;
- Quantidade de pacotes por protocolo;
- Volume por IP de origem;
- Volume por IP de destino.

Os protocolos básicos identificados são:

- TCP;
- UDP;
- ICMP;
- ARP;
- OTHER.

Quando o pacote possui uma camada IPv4, os IPs de origem e destino são contabilizados pelo tamanho total do pacote.

---

## 9. Arquitetura lógica

```text
main.py
   |
   v
Seleção de interface e parâmetros
   |
   v
capture.py
   |
   +--> Scapy: captura do pacote
   |
   +--> traffic_statistics.py
   |       |
   |       +--> Estatísticas em memória
   |
   +--> database.py
           |
           +--> SQLite: persistência
```

### Fluxo de processamento

1. A aplicação recebe os parâmetros da linha de comando.
2. O usuário seleciona uma interface, caso ela não seja informada.
3. O Scapy captura um pacote.
4. O pacote é enviado ao módulo de estatísticas.
5. O protocolo, IPs, portas e tamanho são identificados.
6. Os metadados são gravados no SQLite.
7. As informações resumidas são exibidas no terminal.
8. Ao finalizar, as estatísticas acumuladas são apresentadas.

---

## 10. Execução via Docker

### 10.1 Construir a imagem

```powershell
docker compose build
```

Ou:

```powershell
docker build -t network-traffic-analyzer .
```

### 10.2 Executar com Docker Compose

```powershell
docker compose run --rm network-analyzer
```

### 10.3 Executar diretamente

```powershell
docker run --rm -it network-traffic-analyzer
```

### Observação importante sobre Windows

O Docker Desktop para Windows executa containers Linux em uma camada de virtualização. Por esse motivo, o container normalmente não enxerga diretamente a interface Wi-Fi física do Windows.

Durante os testes no Windows, o container pode listar somente interfaces virtuais do ambiente Docker.

Para captura real em Linux, recomenda-se executar o container em um host Linux com as permissões necessárias, por exemplo:

```yaml
services:
  network-analyzer:
    build: .
    network_mode: host
    cap_add:
      - NET_ADMIN
      - NET_RAW
    volumes:
      - ./data:/app/data
    stdin_open: true
    tty: true
```

A configuração `network_mode: host` e as capacidades de rede devem ser avaliadas de acordo com o ambiente Linux utilizado.

---

## 11. Decisões técnicas

### 11.1 Uso do Scapy

O Scapy oferece suporte à captura, leitura e análise de diferentes protocolos. Isso reduz a quantidade de código necessário e permite evolução futura para análise mais detalhada.

### 11.2 Uso do SQLite

O SQLite foi escolhido por ser leve, embarcado e adequado para um MVP. Em cenários de alta taxa de captura, múltiplos agentes ou consultas concorrentes, pode ser necessário migrar para PostgreSQL ou outro banco de dados.

### 11.3 Armazenamento de metadados

A aplicação armazena os metadados em vez do pacote bruto. Essa decisão reduz o uso de armazenamento e limita a retenção de conteúdo potencialmente sensível.

### 11.4 Commit por pacote

A versão inicial realiza a persistência individualmente para simplificar a implementação e garantir que cada pacote seja gravado imediatamente.

Como melhoria futura, recomenda-se utilizar transações em lote, pois o `commit` por pacote pode reduzir o desempenho em capturas de grande volume.

### 11.5 Compatibilidade entre sistemas

A identificação das interfaces foi separada por sistema operacional:

- Windows: utiliza `get_windows_if_list()` e caminhos Npcap;
- Linux: utiliza os nomes convencionais das interfaces, como `eth0`, `ens33` ou `wlan0`.

---

## 12. Limitações atuais

- A identificação de protocolos é básica;
- O suporte principal de análise IP está focado em IPv4;
- IPv6 ainda não possui tratamento específico;
- Não há dashboard gráfico;
- Não há exportação CSV implementada;
- Não há autenticação ou controle de acesso ao banco;
- O armazenamento bruto dos pacotes não está implementado;
- A captura via Docker Desktop no Windows não acessa diretamente a interface física do Windows;
- O desempenho de persistência pode ser melhorado com gravação em lote.

---

## 13. Melhorias futuras

- Dashboard em tempo real;
- Gráficos por protocolo;
- Exportação CSV e JSON;
- Suporte completo a IPv6;
- Armazenamento opcional de pacotes brutos;
- Rotação e retenção automática do banco;
- Fila de processamento entre captura e persistência;
- Persistência em PostgreSQL;
- API REST;
- Alertas para padrões suspeitos;
- Filtros por IP, porta e protocolo;
- Testes automatizados;
- Métricas de desempenho e taxa de perda de pacotes.

---

## 14. Segurança e privacidade

O tráfego de rede pode conter informações sensíveis, como:

- Endereços IP internos;
- Nomes de hosts;
- Metadados de aplicações;
- Informações de comunicação;
- Conteúdo de protocolos não criptografados.

Por isso:

- A captura deve ser executada somente em redes autorizadas;
- O arquivo SQLite deve possuir permissões restritas;
- Os dados capturados devem ter uma política de retenção;
- O acesso aos registros deve ser controlado;
- O armazenamento de pacotes brutos deve ser avaliado cuidadosamente.

A aplicação deve ser utilizada exclusivamente em ambientes próprios ou com autorização formal.

---

## 15. Validação da instalação

Verificar o Scapy:

```powershell
python -c "import scapy; print('Scapy OK')"
```

Verificar o Psutil:

```powershell
python -c "import psutil; print('Psutil OK')"
```

Verificar o SQLite:

```powershell
python -c "import sqlite3; print('SQLite OK')"
```

Verificar os registros armazenados:

```powershell
python -c "import sqlite3; c=sqlite3.connect('data/traffic.db'); print(c.execute('SELECT COUNT(*) FROM captured_packets').fetchone())"
```

---

## 16. Conclusão

O projeto foi estruturado de forma modular, separando captura, estatísticas e persistência.

Essa abordagem facilita a manutenção e permite que novas funcionalidades sejam adicionadas sem concentrar toda a lógica em um único arquivo.

A implementação atual atende ao escopo inicial de captura e análise de tráfego, mantendo espaço para evoluções como dashboard, exportação de dados, processamento em lote e integração com bancos de dados mais robustos.
