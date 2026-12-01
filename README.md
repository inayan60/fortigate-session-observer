# FortiGate Session Observer

Estimativas de consumo IPv4 por origem e interface de saída, calculadas pela diferença entre contadores de sessões FortiGate. O projeto inclui coleta SSH, enriquecimento opcional, saída para InfluxDB e um painel Grafana criado para esta versão pública.

**Não é um medidor de capacidade do link.** Sessões que começam e terminam entre amostras não são observadas; uma sessão nova ou com contadores reiniciados só passa a contribuir depois de duas amostras compatíveis.

## Arquitetura

```text
FortiGate SSH → parser de sessões → delta de bytes/tempo → agregação por origem/WAN
                                                       ↓
                      mapa local de aplicações + ASN/logs HTTPS opcionais
                                                       ↓
                          InfluxDB v2 write API → Grafana / InfluxQL
```

- `collector.py`: leitura paginada com timeout e limite de 64 MiB, descoberta de índices das interfaces explicitamente selecionadas, parser, deltas, enriquecimento e line protocol.
- `enrichment.py`: cache ASN com consultas DNS limitadas e consulta de hostname nos logs HTTPS. O hostname exige correspondência de sessão, origem, destino, portas e protocolo; não é inferido de um IP compartilhado.
- `fixtures/`: duas amostras inteiramente sintéticas com duas saídas, sessão nova, reset, fluxo de entrada e bloco incompleto.
- `grafana/dashboard.json`: painel independente, com datasource escolhido na importação, sem UID de uma instalação existente.

## Execução offline

Requer **Python 3.11 ou superior**. Instalação das dependências precisa de acesso ao índice; demo e testes, depois de instalados, não precisam de rede.

```bash
python -m venv .venv
# Windows:
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m unittest -v
.venv/Scripts/python collector.py --demo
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

Importe `grafana/dashboard.json` pela interface de importação e escolha uma fonte InfluxDB configurada para **InfluxQL**. O armazenamento usa `/api/v2/write`; em InfluxDB 2, InfluxQL requer o mapeamento DBRP e autenticação de consulta apropriados. O painel não cria datasource, bucket, permissões ou DBRP. Para uma fonte exclusivamente Flux, adapte as consultas.

O painel mostra consumo estimado e última amostra de sucesso, não um SLA. A última amostra dentro da janela pode ser antiga; confira o horário e a frequência da coleta antes de interpretar um valor. Não foi realizado teste de renderização em uma instância Grafana.

## Segurança, limites e reversão

- A saída real pode conter IPs de origem/destino, usuários e hostnames: isso é telemetria sensível. Restrinja acesso e retenção no banco e no Grafana. Não publique dumps reais em issues.
- IPv6, mudanças de layout do FortiOS, aceleração/offload, sessões muito curtas e sessões omitidas tornam o resultado incompleto. Blocos sem os campos necessários são ignorados; uma resposta inteira não reconhecida falha sem heartbeat de sucesso.
- O timeout e o limite de memória reduzem risco, mas não estabelecem um limite de carga no equipamento. Não há reconexão/retry automático nesta aplicação.
- Há uma identidade de dispositivo genérica `observer`: use um bucket isolado por coletor; não junte equipamentos diferentes sem adicionar uma dimensão de dispositivo.
- Para reverter a implantação, encerre o processo e remova apenas o painel/dados/usuário criados para ele, após aprovação. O projeto não altera políticas de firewall; interromper a coleta não remove dados já gravados. Revogue os segredos e trate o cache conforme a política de retenção.

## Fontes e escopo público

Lista explícita de reaproveitamento: somente `collector.py` e `enrichment.py`. `test_collector.py` e `requirements.txt` foram consultados para entender os contratos, mas a suíte foi refeita e as versões foram verificadas no PyPI. Lista de publicação desta entrega: esses dois módulos, `test_collector.py`, `requirements.txt`, `.gitignore`, este README, `fixtures/before.txt`, `fixtures/after.txt`, os dois JSON de `examples/` e `grafana/dashboard.json`. Arquivos de configuração real e gerados durante a execução não integram essa lista.

Foram reaproveitados exclusivamente os módulos de coleta e enriquecimento autorizados, após leitura e adaptação. Configurações privadas, catálogos, dashboards exportados, unidades de serviço, implantação, evidências e documentação do ambiente de origem ficaram de fora. Fixtures, testes, exemplos e painel desta pasta são próprios desta versão pública. Não foram encontrados cabeçalhos de licença nos módulos de origem selecionados; dependências mantêm suas próprias licenças.

Referências de dependências, consultadas em 01/12/2026:
- https://pypi.org/pypi/paramiko/json
- https://pypi.org/pypi/dnspython/json

A validação fornecida é offline. Ela não demonstra implantação, coleta em produção, compatibilidade com uma versão específica do FortiOS ou renderização no Grafana.

## Licença

Código sob [MIT](LICENSE), com autorização do titular. Dependências e marcas mantêm seus próprios termos. Projeto independente, sem afiliação ou endosso da Fortinet ou da Grafana Labs.
