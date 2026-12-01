# Jarvis AIOps

> Agente AIOps autônomo (read-only) de investigação de incidentes e chat SRE para **Zabbix 7.0** e **SigNoz (OpenTelemetry)** via **Model Context Protocol (MCP)** — com router multi-provedor, supressão anti-flap, memória vetorial e loop de feedback no Telegram.

[Read in English (README.md)](./README.md)

![Arquitetura Jarvis AIOps](./docs/architecture.png)

---

## Principais Recursos

- **Router LLM Multi-Provedor (`app/llm_router.py`)**: Suporte nativo a **Google Gemini** (`GEMINI_API_KEY`), **Anthropic Claude** (`ANTHROPIC_API_KEY`), **OpenAI / OpenRouter** (`OPENAI_API_KEY` + `OPENAI_BASE_URL`) e **Ollama local** (`OLLAMA_BASE_URL`), com fallback automático em `429`/`500`/`502`/`503` e cooldown progressivo.
- **Guardrail MCP Estritamente Read-Only (`app/mcp_loader.py`)**: Allowlist explícita de 37 ferramentas somente leitura do Zabbix (de 231+) e bloqueio por regex/denylist de verbos de escrita no SigNoz e demais MCPs.
- **Esteira Anti-Ruído estilo Keep (`app/memory.py`, `app/server.py`)**:
  - **Debounce pós-disparo** (`60s` padrão) preservando integralmente o prazo de investigação após acordar.
  - **Check pré-LLM de recovery** (`zabbix__event_get` conferindo `r_eventid != '0'`) cancelando flaps antes de gastar tokens.
  - **Agrupamento multi-host e `same_trigger`** (`180s`) consolidando quedas simultâneas em uma única análise.
  - **Circuit Breaker autônomo** (`12/h` com downgrade após `6/h` e teto `60/dia`) sem nunca bloquear comandos manuais no `/ask`.
- **Enriquecimento Determinístico Pré-LLM estilo Robusta (`app/enrichment.py`)**: Lê topologia viva via tags do Zabbix (`tier`, `role`, `service`, `ingress`, `depends_on`, `app_host`), descobre dinamicamente o catálogo do SigNoz (diferenciando serviços `logs+traces` de proxies `traces-only` como `traefik`), e injeta problemas ativos, árvore de dependências e erros recentes antes da iteração 1.
- **Compactação estilo HolmesGPT + Runbooks JSON (`app/react_loop.py`, `app/runbooks/`)**: Saídas > `6.000` chars são compactadas por modelo leve preservando IPs, erros, timestamps e `trace_id`s; 6 runbooks JSON modulares carregados sob demanda.
- **Busca Híbrida 2-Stage (`sqlite-vec` + SQLite `FTS5 BM25` + RRF `k=60`) & Ciclo de Aprendizado (`app/memory.py`, `app/knowledge_indexer.py`)**:
  - Combina busca vetorial densa (`sqlite-vec`) com ranking léxico exato (`SQLite FTS5 BM25`) via Reciprocal Rank Fusion — capturando códigos exatos (`ORA-00001`, `st[1025]`, `UT010029`) e funcionando via FTS5 mesmo sem chave de embedding (ex.: setups 100% locais com Ollama).
  - Respostas do `/ask` avaliadas com `👍` no Telegram são promovidas automaticamente para `knowledge_chunks` (`verified_ask`) e removidas imediatamente em caso de `👎`.
  - Indexador semântico de documentos Markdown por seção (`##` / `###`) via `POST /admin/index-docs` com sanitização de segredos.
- **Streaming SSE em Tempo Real, Hardening HTTP & `SRE-Eval` Offline (`app/events.py`, `app/server.py`, `app/sre_eval.py`)**:
  - `GET /events/stream` transmitindo cada passo do loop ReAct (`PREFETCH`, `RECALL`, `THINK`, `TOOL_CALL`, `COMPLETED`).
  - Headers HTTP defensivos (`nosniff`, `DENY`, `no-referrer`), sanitização de respostas `500` e cache TTL (`15s`) no `/readiness`.
  - Suíte determinística sem custo de LLM (`python3 app/sre_eval.py`) medindo `Hit Rate@K`, `MRR`, `Keyword Coverage` e `Action Safety Score`.

---

## Como Subir Rapidamente

```bash
git clone https://github.com/virgiliojr94/jarvis-aiops.git
cd jarvis-aiops
cp .env.example .env
# Preencha JARVIS_AUTH_TOKEN, idioma (JARVIS_LANGUAGE=pt-BR), sua chave de LLM e URLs MCP
docker compose up -d --build
curl -sf http://localhost:8765/health
```

### Rodando os testes locais

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
for f in tests/test_*.py; do python3 "$f"; done
```

---

## Endpoints REST (`:8765`)

Todos os endpoints (exceto `/health` e `/readiness`) exigem `Authorization: Bearer <JARVIS_AUTH_TOKEN>`.

- `POST /ask`: Investigação interativa read-only com contexto conversacional (`session_id`).
- `POST /diagnose`: Diagnóstico automático de eventos Zabbix (`async: true` habilita fila SQLite, debounce, check `r_eventid`, agrupamento e Circuit Breaker).
- `POST /feedback`: Registra voto `up`/`down`, ajusta `feedback_score` e promove/remove Q&As do `/ask`.
- `GET /events/stream`: Server-Sent Events (`agent_step`) transmitindo o progresso do ReAct em tempo real.
- `POST /admin/index-docs`: Indexa post-mortems e runbooks Markdown (`##`/`###`) no SQLite + `FTS5`.
- `GET /admin/stats`: Estatísticas operacionais da fila, feedbacks, incidentes e base de conhecimento.
- `POST /admin/reload-prompt`: Recarrega arquivos de prompt sem reiniciar o container.

---

## Licença

[MIT](./LICENSE)
