# Fundamentos de Segurança da Informação

## Conceitos essenciais

### Vulnerabilidade

Uma vulnerabilidade é uma fraqueza em um sistema, aplicação ou processo que pode ser explorada para causar um comportamento indesejado. Exemplos: senha padrão em um dispositivo, software desatualizado, código que aceita entrada sem validação.

### Ameaça

Uma ameaça representa qualquer agente, evento ou circunstância com potencial de explorar uma vulnerabilidade. Pode ser um atacante externo, um funcionário mal-intencionado ou até um erro humano.

### Risco

Risco é a combinação entre:

- **probabilidade**: a chance de a vulnerabilidade ser explorada;
- **impacto**: as consequências caso isso aconteça.

Um sistema exposto na internet tem probabilidade maior de ataque do que um sistema isolado. Uma falha em dados de pagamento tem impacto maior do que uma falha em dados públicos.

---

## Tríade CIA

A base de toda análise de segurança. Cada princípio representa um objetivo de proteção.

### Confidencialidade

Garantir que apenas pessoas autorizadas acessem a informação. Uma falha aqui expõe dados sensíveis. Exemplo: vazar senhas de usuários.

### Integridade

Garantir que informações não sejam alteradas indevidamente. Uma falha aqui compromete a confiabilidade dos dados. Exemplo: um atacante modificar registros de transações financeiras.

### Disponibilidade

Garantir que sistemas e informações estejam acessíveis quando necessário. Uma falha aqui impede o funcionamento normal. Exemplo: ataque DDoS que derruba um serviço.

---

## Classificação de vulnerabilidades

### CVE (Common Vulnerabilities and Exposures)

Identificador único para vulnerabilidades conhecidas publicamente. Formato: `CVE-ANO-NÚMERO`. Exemplo: `CVE-2021-44228` é a vulnerabilidade Log4Shell.

### CVSS (Common Vulnerability Scoring System)

Escala de 0 a 10 que mede a severidade de uma vulnerabilidade:

| Faixa     | Severidade |
|-----------|------------|
| 0.0       | Nenhuma    |
| 0.1 – 3.9 | Baixa      |
| 4.0 – 6.9 | Média      |
| 7.0 – 8.9 | Alta       |
| 9.0 – 10  | Crítica    |

Leva em conta: vetor de ataque, complexidade, privilégios necessários, interação do usuário e impacto na CIA.

### OWASP Top 10

Lista das dez categorias de vulnerabilidades mais críticas em aplicações web, mantida pela OWASP. Atualizada periodicamente. As mais comuns:

- **A01: Broken Access Control** — controle de acesso falho permite que usuários façam mais do que deveriam.
- **A02: Cryptographic Failures** — uso incorreto ou ausente de criptografia expõe dados sensíveis.
- **A03: Injection** — entradas do usuário não validadas são interpretadas como comandos. SQL Injection é o exemplo clássico.

---

## SQL Injection

### O que é

SQL Injection é uma vulnerabilidade de injeção onde o atacante insere código SQL malicioso em um campo de entrada. Se a aplicação concatenar essa entrada diretamente em uma query, o banco de dados executará o código injetado.

### Como acontece

Código vulnerável em Python:

```python
# Vulnerável: concatenação direta
query = "SELECT * FROM usuarios WHERE usuario='" + usuario + "' AND senha='" + senha + "'"
```

Se o atacante inserir `' OR '1'='1` como usuário, a query se torna:

```sql
SELECT * FROM usuarios WHERE usuario='' OR '1'='1' AND senha='...'
```

Como `'1'='1'` é sempre verdadeiro, o atacante bypassa a autenticação.

### Como corrigir

Usar consultas parametrizadas (prepared statements):

```python
# Seguro: parâmetros separados da query
cursor.execute("SELECT * FROM usuarios WHERE usuario=? AND senha=?", (usuario, senha))
```

O banco de dados trata os parâmetros como dados, nunca como código.

### Princípio afetado

Confidencialidade e Integridade — o atacante pode ler, modificar ou deletar dados do banco.

---

## MITRE ATT&CK

Framework que cataloga táticas, técnicas e procedimentos (TTPs) usados por atacantes reais. Usado por equipes de segurança para entender, detectar e responder a ameaças.

Estrutura principal:

- **Táticas**: o objetivo do atacante em cada fase (ex: Acesso Inicial, Execução, Persistência, Exfiltração).
- **Técnicas**: como o objetivo é alcançado (ex: T1190 — Exploit Public-Facing Application).
- **Procedimentos**: implementações específicas de uma técnica por um grupo de atacantes.

### Técnicas relevantes para aplicações web

| Técnica | ID     | Descrição |
|---------|--------|-----------|
| Exploit Public-Facing Application | T1190 | Explorar vulnerabilidades em aplicações expostas, como SQL Injection |
| Valid Accounts | T1078 | Usar credenciais legítimas obtidas por bypass de autenticação |
| Data from Information Repositories | T1213 | Exfiltrar dados de bancos de dados comprometidos |

Referência: https://attack.mitre.org

---

## Boas práticas defensivas

- Manter sistemas e dependências atualizados.
- Validar e sanitizar toda entrada do usuário.
- Usar consultas parametrizadas em vez de concatenação de SQL.
- Aplicar o princípio do menor privilégio: cada componente acessa só o que precisa.
- Implementar autenticação forte (MFA quando possível).
- Monitorar logs e criar alertas para comportamentos anômalos.
- Realizar backups regulares e testar a restauração.
- Corrigir vulnerabilidades conhecidas (CVEs) com base na severidade.
- Usar ambientes de laboratório separados para testes de segurança — nunca testar em produção.
