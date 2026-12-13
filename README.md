# NemesIIS Scanner

Fingerprinting remoto de **Microsoft IIS** e **ASP.NET** via HTTP/HTTPS.
Script único em Python, **somente biblioteca padrão**, sem dependências.

> Ele identifica *indícios* de IIS/ASP.NET a partir de respostas HTTP. **Não** confirma
> vulnerabilidade, explorabilidade ou estado de patch.

---

## ⚠️ Uso autorizado

Use apenas em sistemas que você possui ou tem **autorização expressa** para testar.
O scanner envia poucas requisições `GET` benignas por endpoint, mas isso ainda é tráfego
de reconhecimento. Você é responsável pelo uso que fizer da ferramenta.

---

## Recursos

- Probes benignos: `/`, `/robots.txt`, `/WebResource.axd`, `/Trace.axd` e um `.aspx` aleatório
- Indicadores por **headers** (`Server`, `X-Powered-By`, `X-AspNet-Version`,
  `X-AspNetMvc-Version`, `Set-Cookie`, `WWW-Authenticate`) e por **corpo** (página de erro do
  ASP.NET, `__VIEWSTATE`, páginas de erro/boas-vindas do IIS)
- Estimativa do Windows Server a partir da versão do IIS
- Alvos: domínio, IP, IPv6, URL, `host:porta`, **CIDR** e arquivo de lista
- `--follow` para seguir redirects (somente mesmo host)
- `--resolve` (estilo `curl`) para testar um IP específico com o `Host`/SNI correto
- `--force-tls` para certificados inválidos e IIS legado (TLS 1.0/1.1)
- Execução concorrente, saída em terminal e **JSON** completo
- Saída sanitizada contra injeção de sequências ANSI vindas do servidor

## Requisitos

- Python **3.9+**
- Nenhuma dependência externa

## Instalação

```bash
git clone https://github.com/andreprs9/nemesiis-scanner.git
cd nemesiis-scanner
python3 nemesiis_scanner.py -h
```

## Uso rápido

```bash
# Um alvo, portas padrão (80,443,8080,8443,8888)
python3 nemesiis_scanner.py -t example.com

# Seguindo redirects e salvando JSON
python3 nemesiis_scanner.py -t example.com --follow -o resultado.json

# Lista de alvos, portas específicas, 20 workers
python3 nemesiis_scanner.py -f examples/targets.txt -p 80,443 -w 20

# Faixa CIDR
python3 nemesiis_scanner.py -t 198.51.100.0/28 -p 443 --force-tls

# Testar um IP específico mantendo Host/SNI do domínio
python3 nemesiis_scanner.py -t https://example.com --resolve example.com:443:203.0.113.10
```

## Opções

| Opção | Descrição | Padrão |
|---|---|---|
| `-t, --target` | IP, domínio, URL ou CIDR | – |
| `-f, --file` | Arquivo com alvos (um por linha, `#` comenta) | – |
| `-p, --ports` | Portas separadas por vírgula | `80,443,8080,8443,8888` |
| `--timeout` | Timeout por conexão, em segundos (0–120) | `5` |
| `-w, --workers` | Número de workers (1–50) | `5` |
| `--force-tls` | Ignora validação de certificado e aceita TLS/cifras legadas | desligado |
| `--resolve HOST[:PORT]:IP` | Força a resolução de um host para um IP (repetível; IPv6 entre `[]`) | – |
| `--follow` | Segue redirects 3xx **do mesmo host** | desligado |
| `--max-redirects` | Máximo de saltos com `--follow` (1–10) | `3` |
| `-o, --json ARQUIVO` | Salva os resultados completos em JSON | – |
| `-v, --verbose` | Detalha também endpoints sem resposta | desligado |

Informe `-t` e/ou `-f` (pelo menos um). Alvos duplicados são removidos.

### Como os alvos viram endpoints

| Alvo | O que é testado |
|---|---|
| `example.com` | Cada porta de `-p` (80 → http, 443 → https, demais → https **e** http) |
| `example.com:8080` | Somente a porta 8080, em https e http |
| `https://example.com` | Somente https na 443 |
| `http://example.com:8080/x` | Somente http na 8080 (o path é ignorado; os probes vão na raiz) |
| `10.0.0.0/30` | Expandido em IPs individuais, cada um tratado como acima |

## Como funciona

1. Para cada endpoint, envia `GET` nos probes (`/`, `/robots.txt`, `/WebResource.axd`,
   `/Trace.axd`, `/<aleatório>.aspx`) com `Connection: close` e `Accept-Encoding: identity`.
2. Se o **primeiro** probe nem conecta (refused, timeout, TLS), os demais são pulados.
3. Lê até 32 KB do corpo e procura assinaturas conhecidas.
4. Com `--follow`, cada probe que responde 3xx é seguido até o limite, **só para o mesmo host**.
   As respostas de todos os saltos entram no fingerprint.
5. Consolida os sinais e classifica.

### Classificações

| Classificação | Critério |
|---|---|
| `ASPNET_STRONG` | `X-Powered-By: ASP.NET`, `X-AspNet(Mvc)-Version` ou página de erro do ASP.NET |
| `POSSIBLE_ASPNET` | Cookies `ASP.NET_SessionId` / `.ASPXAUTH` / `__RequestVerificationToken` ou `__VIEWSTATE` no corpo |
| `IIS_ONLY` | `Server: Microsoft-IIS/x` ou página de erro/boas-vindas do IIS, sem sinal de ASP.NET |
| `HTTP_RESPONDED` | Respondeu HTTP, sem indício de IIS/ASP.NET |
| `NO_FINGERPRINT` | Nenhuma resposta HTTP válida |

A classificação é por **sinais**, não por prova. Exemplo: `ASPNET_STRONG` por header não garante que
`/WebResource.axd` ou `/Trace.axd` existam (apps MVC/Razor ou com `customErrors` retornam 404).

### Estimativa de Windows (a partir do IIS)

| IIS | Windows (aproximado) |
|---|---|
| 10.0 | Server 2016 / 2019 / 2022 (ou Windows 10/11) |
| 8.5 | Server 2012 R2 (ou Windows 8.1) |
| 8.0 | Server 2012 (ou Windows 8) |
| 7.5 | Server 2008 R2 (ou Windows 7) |
| 7.0 | Server 2008 (ou Windows Vista) |
| 6.0 | Server 2003 / XP x64 |

É apenas uma dica: o header `Server` pode ser removido, alterado ou vir de um proxy.

## Exemplo de saída

```text
 NemesIIS Scanner v3.2
 Remote Fingerprinting
--------------------------------------------------------------------
Targets: 1
Endpoints: 8
Workers: 5
Timeout: 5s
Force TLS: False
Follow: True (máx 3)
--------------------------------------------------------------------

====================================================================
TARGET: http://example.com:80
CLASSIFICATION: ASPNET_STRONG
TIME: 0.52s
INDICATORS: IIS, ASP.NET
SERVER: Apache/2.4.57 | Microsoft-IIS/10.0
X-POWERED-BY: ASP.NET
WINDOWS (estimado pelo IIS): Windows Server 2016/2019/2022 (ou Windows 10/11)
--------------------------------------------------------------------
/                            HTTP 301 > 200  @ https://example.com/?tenant=X
/robots.txt                  HTTP 301 > 404  @ https://example.com/?tenant=Xrobots.txt
/WebResource.axd             HTTP 301 > 404  @ https://example.com/?tenant=XWebResource.axd
/Trace.axd                   HTTP 301 > 404  @ https://example.com/?tenant=XTrace.axd
/pdqybhrtrf.aspx             HTTP 301 > 404  @ https://example.com/?tenant=Xpdqybhrtrf.aspx
====================================================================
[-] http://example.com:8080                        Connection refused
[-] https://example.com:8443                       Timeout
```

Leitura das linhas de probe:

- `HTTP 200` – resposta direta.
- `HTTP 301 -> <Location>` – redirect **não** seguido (sem `--follow`).
- `HTTP 301 > 200  @ <url final>` – redirect seguido; mostra a cadeia de status.
- `[não seguido: ...]` – motivo de o redirect não ter sido seguido:
  `fora do escopo (outro host)`, `loop de redirect`, `limite de redirects`, `Location inválido`.
- `[ASP.NET Error Page]`, `[WebForms ViewState]`, ... – assinaturas encontradas no corpo.

`stdout` contém os resultados e `stderr` o progresso, então dá para redirecionar a saída sem ruído:

```bash
python3 nemesiis_scanner.py -f alvos.txt > relatorio.txt
```

## Formato do JSON (`-o`)

```jsonc
{
  "scanner": "NemesIIS-Scanner/3.2",
  "generated_at": "2026-12-12T10:00:00-0300",
  "results": [
    {
      "endpoint": {
        "scheme": "https", "host": "example.com", "port": 443,
        "connect": "example.com", "host_header": "example.com"
      },
      "fingerprint": {
        "classification": "ASPNET_STRONG",
        "indicators": ["IIS", "ASP.NET"],
        "servers": ["Microsoft-IIS/10.0"],
        "powered": ["ASP.NET"],
        "aspnet_headers": [],
        "iis_versions": ["10.0"],
        "windows_hint": ["Windows Server 2016/2019/2022 (ou Windows 10/11)"],
        "statuses": [200, 404, 404, 404, 404]
      },
      "probes": [
        {
          "path": "/",
          "url": "https://example.com/",
          "status": 200,
          "reason": "OK",
          "headers": { "server": ["Microsoft-IIS/10.0"], "set-cookie": ["..."] },
          "body_hints": [],
          "hops": []              // respostas 3xx intermediárias (com --follow)
          // "redirect_skipped": "fora do escopo (outro host)"
          // "error": "Timeout"   // em vez de status/headers, quando falha
        }
      ],
      "elapsed": 0.46
    }
  ]
}
```

Nomes de headers ficam em minúsculas e cada um guarda uma **lista** de valores
(preserva `Set-Cookie` repetido).

Se você interromper com `Ctrl+C`, os resultados já coletados são salvos em `-o`.

## Códigos de saída

| Código | Significado |
|---|---|
| `0` | Execução concluída |
| `1` | Nenhum endpoint válido para analisar |
| `2` | Erro de argumentos (`argparse`) |
| `130` | Interrompido pelo usuário |

## Segurança e decisões de projeto

- **Redirects só no mesmo host.** O scanner não sai do escopo sozinho; redirect para outro domínio
  é apenas reportado.
- **Saída sanitizada.** Valores vindos do servidor (`Server`, `Location`, erros) passam por
  `clean()`, que troca caracteres de controle por `?`.
- **`Location` re-encodado.** O path/query seguido é percent-encoded antes de ser enviado.
- **`--force-tls` desativa a verificação de certificado** e reduz o nível de segurança do TLS.
  Use só para fingerprinting, nunca para enviar dados sensíveis.
- **Poucas requisições.** ~5 `GET` por endpoint (mais os saltos do `--follow`). Ajuste
  `-w`/`--timeout` para não sobrecarregar ambientes frágeis.
- **Listas de alvos e resultados de clientes não devem ir para o Git.** O `.gitignore` já
  ignora `*.json` e `targets.txt` fora de `examples/`.

## Limitações

- Os probes sempre vão na **raiz**; o path de uma URL informada é ignorado.
- Somente HTTP/1.1; sem HTTP/2.
- Lê apenas os primeiros 32 KB de cada resposta.
- Sem checagem de CVEs ou de nível de patch.
- `Server`/`X-Powered-By` podem ser removidos ou falsificados, e WAF/CDN/proxy reverso podem
  mascarar o backend (por isso o resultado é uma classificação de **indícios**).
- Sem limite de requisições por segundo (apenas número de workers e timeout).

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Os testes cobrem parsing de alvos/portas/`--resolve`, CIDR, classificação, assinaturas de corpo,
resolução de redirect e integração com um servidor HTTP local (com e sem `--follow`).
O CI do GitHub Actions roda em Python 3.9 a 3.13.

## Estrutura do projeto

```text
nemesiis-scanner/
├── nemesiis_scanner.py        # scanner (arquivo único)
├── examples/targets.txt       # exemplo de lista de alvos
├── tests/test_scanner.py      # testes unitários e de integração
├── .github/workflows/tests.yml
├── CHANGELOG.md
├── LICENSE                    # MIT
└── README.md
```

## Roadmap

- [ ] Probes relativos ao path da URL informada (apps em subdiretório do IIS)
- [ ] Saída CSV
- [ ] Limite de requisições por segundo

## Licença

[MIT](LICENSE)
