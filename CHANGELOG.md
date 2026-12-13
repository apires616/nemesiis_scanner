# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [3.2] - 2026-12-12

### Adicionado
- `--follow`: segue redirects 3xx (301, 302, 303, 307, 308) **somente para o mesmo host**
  (scheme e porta podem mudar, ex.: `http:80` → `https:443`).
- `--max-redirects N`: limite de saltos com `--follow` (padrão 3, máx. 10).
- Detecção de loop de redirect, estouro de limite e redirect fora de escopo, anotados no probe
  (`redirect_skipped`).
- O fingerprint passa a considerar as respostas de todos os saltos; os saltos intermediários
  ficam em `hops` no JSON.
- Testes automatizados (`unittest`) e workflow de CI no GitHub Actions.

### Alterado
- O `Location` exibido na saída subiu de 60 para 150 caracteres (`LOCATION_LIMIT`).
- O path do `Location` é re-encodado antes de ser enviado, evitando bytes arbitrários
  vindos de servidores hostis.

## [3.1] - 2026-12-12

### Corrigido
- Cabeçalhos repetidos (ex.: vários `Set-Cookie`) eram sobrescritos; agora todos são preservados.
- Alvo com porta explícita (`host:8080`) era escaneado em todas as portas de `-p`.
- Checagem de cookie usava `aspnet_sessionid`, que nunca casava com `ASP.NET_SessionId`.
- Removido código morto (checagem `webresource.axd` com `pass` e campo `path` não utilizado).

### Adicionado
- Leitura de até 32 KB do corpo e assinaturas: página de erro do ASP.NET, `__VIEWSTATE`,
  páginas de erro e de boas-vindas do IIS.
- Headers `X-AspNet-Version`, `X-AspNetMvc-Version`, ASP.NET Core/Kestrel e
  `WWW-Authenticate` NTLM/Negotiate.
- Classificação `ASPNET_STRONG`, separada de `POSSIBLE_ASPNET`.
- Estimativa de versão do Windows a partir da versão do IIS.
- Alvos em CIDR, comentários inline (`#`) e arquivos com BOM.
- `-o/--json` (saída completa, salva parcial no Ctrl+C) e `-v/--verbose`.
- `--force-tls` agora aceita TLS 1.0+ e cifras legadas (`SECLEVEL=0`) para IIS antigo.
- Sanitização de caracteres de controle na saída (anti injeção de escape ANSI).

### Alterado
- Aborta os demais probes se o primeiro não conecta (antes: até 20 s por endpoint morto).
- Deadline total na leitura do corpo.
- Progresso enviado para `stderr`; endpoints sem resposta viram uma linha única.

## [3.0]

- Versão inicial: probes em `/`, `/robots.txt`, `/WebResource.axd`, `/Trace.axd` e `.aspx`
  aleatório; classificação por `Server`, `X-Powered-By` e cookies; `--resolve`,
  múltiplos workers e `--force-tls`.
