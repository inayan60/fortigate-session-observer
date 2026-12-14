# FortiGate Session Observer

Estimativas de consumo IPv4 por origem e interface de saída, calculadas pela diferença entre contadores de sessões FortiGate. O projeto inclui coleta SSH, enriquecimento opcional, saída para InfluxDB e um painel Grafana criado para esta versão pública.

**Não é um medidor de capacidade do link.** Sessões que começam e terminam entre amostras não são observadas; uma sessão nova ou com contadores reiniciados só passa a contribuir depois de duas amostras compatíveis.

## Dashboard e demonstração

Visão por WAN com superfícies transparentes, download/upload e ranking. As tabelas permanecem diretamente acessíveis. Selecione uma origem no ranking para ver aplicações, domínios, IPs de destino e taxas estimadas daquela origem.

**Ilustrações sintéticas de uma versão anterior do dashboard**, capturadas em Grafana 12.1.1 local com Business Charts 7.0.0 e TestData. Todos os usuários, IPs, domínios, aplicações e séries de tráfego são fictícios. As imagens podem mostrar títulos e rótulos anteriores.

### Visão geral

![Dois links e rankings com dados inteiramente fictícios](docs/images/dashboard-overview.png)

### Consumidores e destinos

![Tabela sintética com endereços de documentação e domínios example.invalid](docs/images/dashboard-consumers.png)

### Acessos por IP de origem

![Detalhe sintético com aplicação, destino e evidência explícita](docs/images/dashboard-user-accesses.png)

`Video.Demo`, `Collaboration.Demo` e a evidência `FortiGate` nas capturas são classificações simuladas, não assinaturas reais. Pequenas diferenças entre números exibidos decorrem do arredondamento.

## Arquitetura

```text
FortiGate SSH → parser de sessões → delta de bytes/tempo → agregação por origem/WAN
                                                       ↓
                      mapa local de aplicações + ASN/logs HTTPS opcionais
                                                       ↓
                          InfluxDB v2 write API → Grafana / Flux ou InfluxQL
```

- `collector.py`: leitura paginada com timeout e limite de 64 MiB, descoberta de índices das interfaces explicitamente selecionadas, parser, deltas, enriquecimento e line protocol.
- `enrichment.py`: cache ASN com consultas DNS limitadas e consulta de hostname nos logs HTTPS. O hostname exige correspondência de sessão, origem, destino, portas e protocolo; não é inferido de um IP compartilhado.
- `fixtures/`: duas amostras inteiramente sintéticas com duas saídas, sessão nova, reset, fluxo de entrada e bloco incompleto.
- `grafana/dashboard.json`: painel básico InfluxQL anterior, preservado para compatibilidade.
- `grafana/dashboard-flux.json`: visão por WAN e detalhamento por IP de origem, com fonte escolhida na importação.
- `grafana/dashboard-demo.json`: demonstração sintética usando TestData, sem firewall, banco ou credenciais.

### Detalhamento sem atribuição indevida

`fortigate_consumer` mantém o total por origem/WAN e seu destino principal, que **não explica sozinho todo o consumo**. O novo measurement `fortigate_consumer_detail` guarda até cinco pares destino/aplicação para cada uma das vinte principais origens por WAN. Um sexto slot, **Outros destinos**, soma exatamente o restante medido. Destinos/aplicações são fields, não tags de cardinalidade aberta.

Agregados, detalhes e heartbeat compartilham timestamp. As consultas Flux exigem correspondência com a amostra recente, evitando exibir grupos antigos como atuais. O detalhe distingue aplicação reconhecida, domínio observado numa sessão e **Não identificado**; não infere serviços por ASN, SSL ou navegador. Um domínio observado na sessão predominante é evidência dessa conexão, não de todas as conexões do grupo. A correlação não valida o início temporal da sessão contra eventual reutilização futura do identificador/fluxo.

O IP de origem identifica a origem observada na amostra. O painel exibe **Usuário observado** em um detalhe somente quando todas as sessões com delta positivo do grupo registram o mesmo usuário válido nas duas amostras. Sessões novas, com reset ou sem tráfego medido ficam fora desse cálculo. **Outros destinos** fica sem identificação. O painel lê o campo `observed_user` e ignora o campo legado `user` dos detalhes já gravados. O campo `user` de `fortigate_consumer` continua representando os usuários agregados por IP e WAN. A confirmação da identidade de uma pessoa exige evidência independente.

## Execução offline

Requer **Python 3.11 ou superior**. Instalação das dependências precisa de acesso ao índice; demo e testes, depois de instalados, não precisam de rede.

```bash
python -m venv .venv
# Windows:
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m unittest -v
.venv/Scripts/python collector.py --demo
python scripts/build_dashboards.py
python scripts/check_publication.py
# Linux/macOS: use .venv/bin/python no lugar de .venv/Scripts/python
```

A demo imprime line protocol no terminal; não abre conexões nem grava dados. O timestamp zero é proposital: não use a demo como carga de dados atuais. A suíte bloqueia conexões de socket e usa respostas HTTPS/DNS simuladas. Não há teste contra um firewall real.

Dependências diretas: Paramiko **5.1.0** e dnspython **2.9.2**, versões não retiradas consultadas nos metadados do PyPI em **01/12/2026**. Os requisitos de Python dessas versões são respectivamente ≥3.9 e ≥3.11. A instalação e os testes desta entrega foram exercitados com Python 3.14; isso não certifica todas as versões intermediárias. Os requisitos diretos são fixados, mas não constituem um lock completo das dependências transitivas.

## Configuração autorizada

1. Crie um diretório privado `config/` fora do controle de versão. Use os JSON de `examples/` como referência para `firewall.json` e `influx.json`. Não há credenciais nesses exemplos.
2. Cadastre a chave SSH em `config/known_hosts` **depois de verificar o fingerprint por um canal confiável**. Uma chave desconhecida ou alterada interrompe a coleta. Não há autoaceite.
3. Forneça `OBSERVER_SSH_PASSWORD` e `OBSERVER_INFLUX_TOKEN` por um gerenciador de segredos ou variáveis de ambiente do processo. Não grave valores no código, nos exemplos ou no histórico do shell.
4. Use conta com os privilégios mínimos necessários aos comandos de diagnóstico. A disponibilidade e a granularidade desses privilégios dependem da versão do FortiOS; confirme no equipamento autorizado.
5. InfluxDB deve usar HTTPS com certificado confiável e token limitado ao bucket. A biblioteca padrão valida CA e hostname; `SSL_CERT_FILE` pode apontar para uma CA privada confiável.

```bash
python collector.py --config-dir config --state-dir state --interval 15 --once
```

Essa opção coleta duas amostras e grava um lote. Sem `--once`, repete até interrupção. O intervalo mínimo é dez segundos; o tempo usado no cálculo é o intervalo real entre os pontos médios das leituras, não apenas o valor configurado.

A coleta envia `diagnose netlink interface list <interface>`, `diagnose sys session filter clear` e `diagnose sys session list`. A limpeza do filtro altera o contexto diagnóstico da sessão SSH, não regras do firewall; não compartilhe essa sessão com operações manuais. Nenhum comando modifica políticas ou reinicia o equipamento. A consulta completa de sessões pode consumir recursos: dimensione o intervalo e teste primeiro em um ambiente autorizado.

### Enriquecimento opcional

- Sem `applications.json`, um ID desconhecido aparece como `ID <n>`. O operador pode fornecer um objeto JSON de IDs e nomes sob licença adequada. **Nenhum catálogo de terceiro é redistribuído.**
- ASN externo só é consultado com `--enable-asn`. Isso revela IPs de destino ao resolvedor e ao serviço de ASN. O cache local guarda IPs, rótulos e validade: proteja-o e defina sua retenção. Endereços reservados não são consultados.
- Hostnames só são consultados se `enable_hostnames` for `true` em `firewall.json`. `https_port` é configurável; `ca_file` aceita uma CA confiável local e `https_sha256` aceita um pin adicional de 64 hexadecimais. O pin **não substitui** validação de CA/hostname. O acesso de logs e `/logincheck` depende da versão, do backend de logs e das permissões; não existe promessa de compatibilidade universal. Não são guardados URLs nem dumps brutos.

### Grafana

Instale **Business Charts 7.x** (`volkovlabs-echarts-panel`, Grafana 11/12), ou uma versão compatível com sua instalação. Importe o JSON pela interface de importação e selecione a fonte solicitada:

| Arquivo | Fonte | Finalidade |
|---|---|---|
| `grafana/dashboard-demo.json` | TestData integrado ao Grafana | Demo sem firewall, banco ou credenciais. |
| `grafana/dashboard-flux.json` | InfluxDB com Flux | Visão por WAN e detalhes do coletor. |
| `grafana/dashboard.json` | InfluxDB com InfluxQL | Painel básico anterior. |

Na versão Flux, ajuste a constante oculta `bucket` ao nome do seu bucket. `wan1`/`wan2` são exemplos; adapte filtros e rótulos se as interfaces forem outras. Esta edição mostra **somas estimadas de sessões**, não contadores autoritativos de interface. Os dashboards não criam datasource, bucket, retenção, permissões ou DBRP. InfluxQL no InfluxDB 2 requer DBRP e autenticação apropriados; Flux requer uma versão do InfluxDB que o suporte.

O filtro de IP/WAN seleciona os dados exibidos. A autorização de cada leitor exige controle de acesso explícito no datasource e nos dados que ele pode consultar.

Na demo, mantenha o período fixo em 01/01/2030. Clique no ranking e volte ao dashboard para selecionar outra origem. A consulta Flux usa os dois minutos finais do período selecionado e a última amostra de sucesso; sem amostra correspondente, não recupera slots antigos como atuais. O detalhamento não é retroativo aos dados agregados anteriores à atualização do coletor. O painel InfluxQL básico mantém a limitação anterior de mostrar a última amostra dentro da janela, potencialmente antiga.

`grafana/operator.js` e `grafana/accesses.js` são as fontes visuais. Execute `python scripts/build_dashboards.py` para regenerar os JSON após editá-las. Os destinos principais das origens elegíveis nas WANs têm prioridade no orçamento compartilhado de hostnames. O limite é de seis tarefas por ciclo. Login e novas tentativas podem acrescentar requisições HTTP.

## Segurança, limites e reversão

- A saída real pode conter IPs de origem/destino, usuários e hostnames: isso é telemetria sensível. Restrinja acesso e retenção no banco e no Grafana. Não publique dumps reais em issues.
- IPv6, mudanças de layout do FortiOS, aceleração/offload, sessões muito curtas e sessões omitidas tornam o resultado incompleto. Blocos sem os campos necessários são ignorados; uma resposta inteira não reconhecida falha sem heartbeat de sucesso.
- O timeout e o limite de memória reduzem risco, mas não estabelecem um limite de carga no equipamento. Não há reconexão/retry automático nesta aplicação.
- Há uma identidade de dispositivo genérica `observer`: use um bucket isolado por coletor; não junte equipamentos diferentes sem adicionar uma dimensão de dispositivo.
- Para reverter a implantação, encerre o processo e remova apenas o painel/dados/usuário criados para ele, após aprovação. O projeto não altera políticas de firewall; interromper a coleta não remove dados já gravados. Revogue os segredos e trate o cache conforme a política de retenção.

## Fontes e escopo público

A edição pública mantém código reutilizável autorizado e seus contratos, exemplos/fixtures sintéticos, testes e dashboards parametrizados. As fontes visuais foram generalizadas, sem nomes de operadoras, UIDs, URLs ou dados da instalação original. O catálogo de aplicações de terceiro não é redistribuído. Configurações privadas, unidades de serviço, documentação de implantação e evidências do ambiente de origem não são publicadas.

Os PNGs permitidos pelo verificador de publicação têm caminhos e hashes explícitos após revisão visual. Qualquer outra imagem/binário exige nova revisão: um scan de texto não examina pixels. Testes e geração são reproduzíveis a partir do clone, sem acesso ao ambiente de origem. Não foram encontrados cabeçalhos de licença nos módulos de origem selecionados; dependências mantêm suas próprias licenças.

Referências de dependências, consultadas em 01/12/2026:
- https://pypi.org/pypi/paramiko/json
- https://pypi.org/pypi/dnspython/json

A suíte e a coleta demonstrativa são offline. As imagens históricas documentam a renderização e a navegação da demo sintética anterior no Grafana local.

## Licença

Código sob [MIT](LICENSE), com autorização do titular. Dependências e marcas mantêm seus próprios termos. Projeto independente, sem afiliação ou endosso da Fortinet ou da Grafana Labs.
