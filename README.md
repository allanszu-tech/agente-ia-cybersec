# agente-ia-cybersec
<br>


**Reproduçãoda aula sobre o app.py**
<br>

Atue como um Especialista em AppSec. Leia o arquivo app.py nesta pasta.
Identifique se existe alguma vulnerabilidade crítica, explique como um atacante poderia explorá-la, cite a técnica correspondente no MITTRE ATT&CK e reescreva o código corrigindo a falha de forma segura.


```
python

import sqlite3

def fazer_login(usuario, senha):
    conexao = sqlite3.connect('banco de dados.db')
    cursor = conexao.cursor()

    # Parâmetros bindados: o ? é preenchido seguramente pela lib sqlite3
    query = "SELECT * FROM usuarios WHERE username = ? AND password = ?"

    cursor.execute(query, (usuario, senha))
    resultado = cursor.fetchone()
    conexao.close()

    if resultado:
        return "Acesso Permitido!"
    else:
        return "Acesso Negado."
```
```
1. Bypass de autenticação – envia usuario = admin' -- e qualquer senha. O -- comenta o restante da query, que vira:
   sql
   SELECT * FROM usuarios WHERE username = 'admin' --' AND password = 'qualquer'
   
   Ou seja: o filtro de senha é ignorado.

2. Extração de dados (UNION) – usa UNION SELECT para colar colunas de outras tabelas e ler senhas, e-mails etc.

3. Manipulação/.drop de dados – com o acesso ao banco, um atacante pode apagar tabelas, alterar dados ou, se o processo rodar com privilégios do BD, executar comandos no servidor (SQLite permite extensões, embora isso dependa da configuração).

MITRE ATT&CK

- T1190 – Exploit Public-Facing Application (Initial Access): exploração de uma aplicação web exposta (neste caso, a lógica de login) para obter acesso não autorizado.
- T1078 – Valid Accounts (Initial Access / Lateral Movement): o ataque consegue se autenticar "como" outra conta, tornando-se um usuário válido do sistema.

O mapeamento principal e mais direto é T1190.
```


**Após atualização do APP.py**


```
O arquivo app.py foi atualizado. Faça uma nova varredura e e confirme se a vulnerabilidade de sql injection foi mitigada.
Teste empírico conduzido (nesta máquina)

| Payload enviado               | Resultado         |
|-------------------------------|-------------------|
| admin' --                     | Acesso Negado.    |
| ' OR 1=1 --                   | Acesso Negado.    |
| ' UNION SELECT ... (extração) | Acesso Negado.    |
| usuário/senha inválidos       | Acesso Negado.    |
| admin / senha123 (legítimo)   | Acesso Permitido! |

Os três ataques de injeção ficaram sem efeito; apenas o login legítimo funciona.Resumo do que foi confirmado

- SQL injection: mitigada. A correção paramétrica está presente e testada.
- Arquivo é sintaticamente válido — a linha estranha python que quebrou a importação anterior foi removida.
- O único restante é estético: um placeholder *** no texto da query, que não interfere no SQL final (já que os valores vêm dos parâmetros ?). Pode ser retirado se quiser deixar o código limpo.

Pequeno refatoramento opcional

Se quiser eliminar ainda mais o _ no código, pode ajustar a query para:

python
query = "SELECT * FROM usuarios WHERE username = ? AND password = ?"
```



<br>

### A especialização que você deu ao agente, e por quê;
<br>

Criei um agente especializado em segurança da informação focado na proteção do serviço SSH em servidores Linux baseados na distribuição Debian.
A motivação para esse projeto surgiu ao observar que muitos administradores mantêm as configurações padrão após instalar o sistema operacional.
Nesse cenário inicial, mecanismos essenciais de defesa — como regras de firewall — não vêm ativados, deixando o ambiente exposto.
O sshd é o daemon responsável por gerenciar conexões criptografadas via protocolo SSH, permitindo o acesso ao shell interativo e a transferência segura de arquivos. Como suasconfiguraçoões ficam registradas no arquivo sshd_config, este agente foi desenvolvido para recomendar boas práticas de hardening nesse arquivo, garantindo o mais alto nível de segurança possível para as conexões remotas de entrada e saída do servidor.


### Quais arquivos criou ou alterou: skill, conhecimento, persona e AGENTS.md;

<br>

**Criado o skill hardening-debian-ssh**
<br>
<br>


<img width="1223" height="708" alt="skill" src="https://github.com/user-attachments/assets/068e76b0-3830-42a7-892d-8181bf7696c4" />
<br>
<br>

**Criado o knownledge hardening-debian.md**
<br>
<br>





```
# Base de Conhecimento: Hardening SSH e Mapeamento MITRE ATT&CK

## Referências de Técnicas MITRE ATT&CK Aplicadas a SSH

- **T1110 — Brute Force:** Tentativas repetidas de adivinhação de senhas ou credenciais contra o serviço SSH.
  - *Configurações relacionadas:* `PasswordAuthentication yes`, `PermitEmptyPasswords yes`, `MaxAuthTries` elevado ou `LoginGraceTime` longo.
  - *Correção indicada:* Priorizar autenticação por chave pública (`PubkeyAuthentication yes`), desativar senhas quando aplicável (`PasswordAuthentication no`), manter `PermitEmptyPasswords no` e reduzir `MaxAuthTries` (ex.: `3`) e `LoginGraceTime` (ex.: `30`).
- **T1078 — Valid Accounts:** Uso de contas válidas (locais, privilegiadas ou comprometidas) para acesso inicial, persistência ou escalonamento.
  - *Configurações relacionadas:* `PermitRootLogin yes` ou `prohibit-password` sem necessidade de acesso direto a `root`, além da ausência de `AllowUsers` / `AllowGroups`.
  - *Correção indicada:* Definir `PermitRootLogin no` (acessando com usuário padrão e elevando via `sudo`) e restringir quem pode autenticar via SSH com `AllowUsers` ou `AllowGroups`.
- **T1021.004 — Remote Services: SSH:** Movimentação lateral e execução remota via sessões ou túneis SSH.
  - *Configurações relacionadas:* `AllowTcpForwarding yes`, `AllowAgentForwarding yes`, `X11Forwarding yes` ou `PermitTunnel yes` habilitados sem necessidade operacional.
  - *Correção indicada:* Desabilitar recursos não utilizados no servidor (`X11Forwarding no`, `PermitTunnel no`, e avaliar `AllowTcpForwarding no` / `AllowAgentForwarding no` conforme o caso de uso).
- **T1098.004 — Account Manipulation: SSH Authorized Keys:** Inserção ou alteração de chaves em `authorized_keys` para persistência.
  - *Configurações relacionadas:* Permissões permissivas em `~/.ssh` ou `authorized_keys`, falta de restrição de contas (`AllowUsers`/`AllowGroups`) ou ausência de auditoria de alterações em chaves autorizadas.
  - *Correção indicada:* Restringir contas habilitadas no SSH, revisar chaves autorizadas periodicamente e exigir permissões restritas em diretórios e arquivos de chaves.

## Boas Práticas de Configuração (`sshd_config` / `sshd_config.d/*.conf`)

- No Debian 12, arquivos em `/etc/ssh/sshd_config.d/*.conf` são incluídos e podem sobrescrever diretivas anteriores; `sshd -T` reflete a configuração efetiva após inclusão e ordem de leitura.
- Antes de aplicar mudanças manualmente em produção, valide a sintaxe com `sshd -t` e mantenha uma sessão ativa de contingência para evitar bloqueio acidental.
```


<br>


**Adicionada uma nova persona persona-herdeningdebian.md**


<br>

<img width="1676" height="718" alt="persona1" src="https://github.com/user-attachments/assets/eb8a8293-d917-48b4-9e2e-323382c1b89a" />
<br>
<br>

**Para o AGENTS.md a nova skill foi acrescentada à lista de segurança.**
<br>
<br>

<<img width="821" height="354" alt="agents2" src="https://github.com/user-attachments/assets/b4cc52b8-63be-4740-af4f-6e8ff6535a90" />



<br>
<br>


<img width="1283" height="265" alt="agents" src="https://github.com/user-attachments/assets/052b862c-9af9-4a0c-8438-38bb9ee923ef" />


<br>
<br>


### Como rodar o agente no harness, e a melhoria que você escolheu.


O harness que estou usando é o Hermes com a melhoria escolhida de fazer um agente para fornecer recomendações para mitigar possíveis riscos, impactos  de vulnerabilidades e prevenção de segurança na configuração de ssh. Estas melhorias ajudam o usuário a verificar a configuração do serviço de servidor ssh, de forma a manter o sshd seguro de ciber ataques.
Para rodar o agente pedimos para que ele atue como um especialista de auditoria de ssh para verificar a configuração do arquivo ssh_config. O agente vai ajudar a verificar falhas já conhecidas e recomendação para aumentar a segurança e diminuir a exposição a vulnerabilidades expostas na internet.



