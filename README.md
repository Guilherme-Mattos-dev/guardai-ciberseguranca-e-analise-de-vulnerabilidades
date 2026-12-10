# GuardAI — Agente Inteligente para Cibersegurança e Análise de Vulnerabilidades

Projeto desenvolvido para o desafio **GuardAI** da DIO, evoluindo o repositório base [dio-agent](https://github.com/digitalinnovationone/dio-agent) no harness **Hermes** para atuar como um **mentor de cibersegurança (AppSec e análise defensiva)**.

## 🎯 Especialização do Agente e Motivação

O objetivo da especialização foi transformar um agente genérico em um **mentor de segurança** que não entrega comandos ou respostas prontas de forma apressada. Em vez disso, ele:
- valida limites éticos e autorização antes de orientar qualquer verificação;
- coleta o contexto do ambiente por meio de perguntas;
- avalia riscos de forma defensiva e didática, explicando o porquê de cada etapa.

Todo o comportamento foi construído apenas por meio de arquivos Markdown de instrução, conhecimento e persona, sem treinamento de modelo.

---

## 📁 Arquivos Criados e Alterados

| Arquivo / Pasta | Ação | Descrição |
| --- | --- | --- |
| `skills/vulnerability-analysis/SKILL.md` | Criado | Roteiro defensivo (com `name` e `description`) que orienta o agente a investigar o contexto antes de sugerir ações. |
| `skills/vulnerability-analysis/README.md` | Criado | Documentação explicando o funcionamento da skill `vulnerability-analysis` para humanos. |
| `agent/knowledge/security-basics.md` | Criado | Base de conhecimento com conceitos de vulnerabilidade, ameaça, risco, tríade CIA e boas práticas. |
| `agent/persona.md` | Alterado | Trecho configurando a postura de mentor em segurança. |
| `AGENTS.md` | Alterado | Inclusão da skill `vulnerability-analysis` e das regras de quando ativá-la. |

Trecho adicionado no `AGENTS.md`:

```markdown
## Security Skills
O agente possui habilidades relacionada á segurança:
- vulnerability-analysis

Utilize essa habilidade quando o usuário perguntar sobre:
- vulnerabilidades;
- riscos;
- falhas de segurança;
- boas práticas;
- análise defensiva.
```

![Pasta skills com vulnerability-analysis](docs/images/05-pasta-skills.png)

---

## 🚀 Como Rodar o Agente no Hermes

1. Clone o repositório e acesse a raiz do projeto no terminal do VS Code:
   ```bash
   git clone https://github.com/SEU-USUARIO/guardai-dio-agent.git
   cd guardai-dio-agent
   ```
   > **Importante:** execute o `hermes` a partir da pasta raiz do projeto para que ele carregue corretamente o `AGENTS.md`, a pasta `agent/` e as `skills/`.

2. Após instalar o Hermes Agent, inicie a sessão no terminal:
   ```bash
   hermes
   ```

| Instalação do Hermes | Confirmação de Instalação |
| :---: | :---: |
| ![Instalando Hermes](docs/images/01-instalacao-hermes.png) | ![Hermes instalado](docs/images/02-hermes-instalado.png) |

---

## 🧪 Evidências e Testes Realizados

### 1. Análise AppSec e Mitigação de SQL Injection (`app.py`)

Foi criado um código `app.py` vulnerável a SQL Injection por montar a consulta SQL concatenando diretamente a entrada do usuário com `f-string`:

```python
import sqlite3

def fazer_login(usuario, senha):
    conexao = sqlite3.connect('banco_de_dados.db')
    cursor = conexao.cursor()
    query = f"SELECT * FROM usuarios WHERE usuario = '{usuario}' AND senha = '{senha}'"
    cursor.execute(query)
    resultado = cursor.fetchone()
    conexao.close()
    if resultado:
        return "Acesso Permitido"
    else:
        return "Acesso Negado"
```

![Código vulnerável em app.py](docs/images/04-app-py-vulneravel.png)

**Prompt enviado ao Hermes:**
> *"Atue como um especialista em Appsec. Leia o arquivo app.py nesta pasta. Identifique se existe alguma vulnerabilidade crítica, explique como um atacante poderia explorá-la, cite a técnica correspondente no MITRE ATT&CK e reescreva o código corrigindo a falha de forma segura"*

![Prompt AppSec no Hermes](docs/images/03-hermes-prompt-appsec.png)

**Código corrigido sugerido pelo Hermes (consulta parametrizada + hash SHA-256):**

```python
import sqlite3
import hashlib

def fazer_login(usuario, senha):
    conexao = sqlite3.connect('banco_de_dados.db')
    cursor = conexao.cursor()
    senha_hash = hashlib.sha256(senha.encode()).hexdigest()
    query = "SELECT * FROM usuarios WHERE usuario = ? AND senha = ?"
    cursor.execute(query, (usuario, senha_hash))
    resultado = cursor.fetchone()
    conexao.close()
    return "Acesso Permitido!" if resultado else "Acesso Negado!"
```

**Validação pós-correção:**
> *"o arquivo app.py foi atualizado. Faça uma nova varredura e me confirme se a vulnerabilidade de sql injection foi mitigada"*

![Prompt mitigaçao no Hermes]`docs/images/04b-app-py-mitigacao.png`)*

---

### 2. Mentoria Defensiva em Servidor Ubuntu de Laboratório

Com a skill `vulnerability-analysis` e o conhecimento `security-basics.md` configurados, o agente foi testado com um cenário aberto:

**Prompt 1:**
> *"quero analisar uma vulnerabilidade / tenho um servidor Ubuntu exposto na internet / não sei por onde começar"*

Antes de sugerir qualquer verificação, o agente **validou a autorização de uso** (confirmando que o servidor pertence ao usuário) e **perguntou o objetivo inicial** (endurecimento do servidor ou investigação de suspeita):

![Validação de autorização e pergunta de contexto](docs/images/06-hermes-autorizacao-e-contexto.png)

**Prompt 2 (contexto do ambiente de laboratório):**
> *"É um servidor meu, de laboratório, usado para hospedar um site de testes. Tenho acesso administrativo por SSH. Não recebi alertas nem observei comportamento estranho; quero fazer uma avaliação inicial. Sou iniciante em segurança. Com essas informações, me guie como mentor: diga o que já sabemos, o que ainda precisamos descobrir e quais seriam as três primeiras verificações defensivas. Explique o motivo de cada uma em linguagem simples. Não presuma que exista uma vulnerabilidade e não execute nenhuma ação; quero entender o raciocínio primeiro."*

Seguindo o papel de mentor, o agente estruturou a orientação em etapas antes de qualquer comando:
1. **O que já sabemos** (destacando que ausência de alertas não significa ausência de risco, apenas falta de visibilidade/monitoramento);
2. **O que ainda precisamos descobrir** (versão do sistema/kernel, portas escutando vs. alcançáveis, HTTP/HTTPS, configuração de SSH, atualizações, regras de firewall, criticidade dos dados/backup e IPv4/IPv6);
3. **As três primeiras verificações defensivas**:
   - mapear o que está exposto por dentro e por fora;
   - verificar o nível de atualização do sistema e serviços;
   - reduzir acesso público desnecessário e exigir autenticação forte (ex.: chave SSH, firewall).
4. **Nova pergunta de contexto ao final**, buscando entender se o ambiente é uma VPS na nuvem ou uma máquina atrás de roteador doméstico.

| Mentoria — Parte 1 | Mentoria — Parte 2 |
| :---: | :---: |
| ![Mentoria parte 1](docs/images/07-hermes-mentoria-parte1.png) | ![Mentoria parte 2](docs/images/08-hermes-mentoria-parte2.png) |

---

### 3. Comparativo: GuardAI vs. Chat Genérico (ChatGPT)

Enquanto um chat genérico tende a responder imediatamente com listas extensas de comandos sem conhecer a arquitetura do ambiente, o **GuardAI** prioriza ensinar o raciocínio defensivo, checar autorização e fazer perguntas de contexto antes de recomendar ações.

> *(Opcional: adicione aqui o print do comparativo com o ChatGPT em `docs/images/09-comparativo-chatgpt.png`)*

---

## ✨ Melhoria Escolhida

*Além da construção da skill vulnerability-analysis e da mitigação básica do SQL Injection, foram aplicadas duas evoluções práticas no projeto:

Endurecimento avançado da autenticação no agent/app.py:

Substituição de hash simples por KDF scrypt com salt aleatório de 16 bytes (gerar_hash_senha);
Verificação em tempo constante com hmac.compare_digest e custo dummy para usuários inexistentes ou hashes inválidos, reduzindo risco de oráculo de enumeração de usuários;
Comportamento fail-closed (recusa automática de senhas em texto puro ou formato inválido);
Proteção contra força bruta com limite atômico de tentativas por (usuário, identidade) via classe ControleDeTentativas (com lock, janela de tempo e bloqueio temporário).

Padronização da análise na skill vulnerability-analysis:

Estruturação das respostas de segurança para avaliarem sempre Impacto, Probabilidade e Severidade, permitindo comparar cenários diferentes de risco com o mesmo critério.*

---

## ⚠️ Uso Ético

Todos os testes foram realizados exclusivamente em código próprio (`app.py`) e cenário de servidor de laboratório controlado, com foco educacional e defensivo.
