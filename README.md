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
Consultei o Gemimi IA para ajudar a criar os arquivos e assim gerar um conteúdo que seja útilizavél na pratica real do dia a dia. Integrei os arquivos ao agente via visual code, revisando, alterando e complementando com mais informações nos arquivos.md para a formação do agente. 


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
<img width="1198" height="716" alt="agents3" src="https://github.com/user-attachments/assets/217dd31c-1100-44a0-b724-75b6d8c705e7" />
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

**Resultado da execuções do agente**

```
Auditoria de SSH no desktop — somente recomendações. Não alterei nenhuma configuração e não executei comandos de serviço; apenas li o que era legível.

O que eu consegui ver

- sshd em execução (PID 986), Debian 12.15, OpenSSH 9.2, porta 2022 e /etc/ssh/sshd_config.d vazio.
- O /etc/ssh/sshd_config ativo não é legível pela minha conta (permissão restrita). Usei o backup /etc/ssh/sshd_config.20251210 (10/12/2025, 3.227 bytes) como base.
  O ativo tem 3.309 bytes e data 09/09/2026, então pode haver diferenças ou blocos Match. As recomendações abaixo partem do backup e dos padrões do OpenSSH 9.2;
  valide no ativo antes de aplicar.
- A permissão restrita do ativo é adequada.

Recomendações

0. Se você não usa acesso remoto ao desktop, desabilite o serviço e feche a porta. A configuração mais segura é não expor o SSH. Se usa, siga abaixo.

Alta

1. Autenticação por chave, sem senha
- No backup, PasswordAuthentication está comentado (padrão yes); KbdInteractiveAuthentication já é no.
- Recomendação: PasswordAuthentication no, mantendo KbdInteractiveAuthentication no e UsePAM yes (se precisar de conta/sessão PAM). Isso fecha o caminho de senha.
- Por que: reduz força bruta e password spraying. MITRE T1110.001/.003 e T1078.003.
- Cuidado: teste o login por chave em uma nova sessão antes de desabilitar senha; mantenha a sessão atual e acesso console. Se precisar de senha para alguns
  usuários, não desabilitar globalmente: use Match ou uma conta separada. MaxAuthTries não bloqueia IP; para brute force persistente, considere rate
  limiting/fail2ban fora do sshd.

2. Root
- No backup, PermitRootLogin está comentado (padrão prohibit-password: root pode entrar por chave, não por senha).
- Recomendação: PermitRootLogin no, usando usuário comum + sudo. Se você depende de root por chave, mantenha prohibit-password e documente; nunca yes.
- MITRE T1078.003.
- Cuidado: se seu único acesso é root por chave, isso pode te bloquear. Garanta usuário sudo e console antes.

3. Contas permitidas
- No backup não há AllowUsers/AllowGroups: qualquer conta válida pode tentar entrar.
- Recomendação: AllowUsers seuusuario (ex.: allan) ou AllowGroups grupo. Inclua administrador e contas de automação/backup.
- MITRE T1078.003.
- Cuidado: teste uma nova sessão; uma lista errada bloqueia o acesso. Não inclua root se possível.

Média

4. X11
- No backup, X11Forwarding yes.
- Recomendação: X11Forwarding no, a menos que use ssh -X para aplicativos gráficos. MITRE T1021.004.
- Cuidado: teste os apps que dependem de X11 antes de desabilitar.

5. Encaminhamento
- No backup, AllowTcpForwarding e AllowAgentForwarding estão comentados (padrão yes); PermitTunnel no.
- Recomendação: AllowAgentForwarding no sempre. AllowTcpForwarding no se não usar túneis/SOCKS/VS Code Remote; se usar, mantenha e restrinja por usuário/Match
  quando possível. MITRE T1572, T1021.004 e T1552.004 (agente).
- Cuidado: túneis podem ser necessários para trabalho remoto; teste antes.

6. Limites de autenticação e sessão
- No backup: MaxAuthTries 6, LoginGraceTime 120s, ClientAliveInterval 0, ClientAliveCountMax 3, MaxSessions 10.
- Recomendação: MaxAuthTries 3, LoginGraceTime 30 (ou 60 se MFA/cliente lento), ClientAliveInterval 300 com CountMax 3 (ou 600/2), MaxSessions 2-5 se não usar
  multiplex/IDE. MITRE T1110 para os limites de autenticação; sessão ociosa reduz a janela de uso de T1078.
- Cuidado: clientes lentos, MFA e multiplex podem falhar; teste.

7. Log
- No backup, LogLevel INFO (comentado).
- Recomendação: LogLevel VERBOSE para auditoria (registra fingerprints de chaves), com retenção/centralização; evite DEBUG em produção. MITRE T1562.003 (mapa
  aproximado).
- Cuidado: volume de logs.

8. Exposição e porta
- No backup, Port 2022 e ListenAddress comentado (todas as interfaces, IPv4/IPv6).
- Recomendação: a porta não padrão reduz ruído, mas não é controle de segurança. Se SSH é só para LAN/VPN, use ListenAddress nesse endereço e/ou firewall; se
  precisa de internet, mantenha 2022 e dependa de chave + limites. MITRE T1046 para exposição/scaneamento.
- Cuidado: mudar porta/interface exige atualizar clientes/firewall; não feche a porta antes de ter acesso alternativo.

Baixa / confirmar

9. Criptografia: sem Ciphers/MACs/KexAlgorithms, o OpenSSH 9.2 usa padrões modernos. Não adicione algoritmos fracos; se precisar de cliente legado, use Match para
   esse cliente. MITRE T1573/T1573.001 se fraco. Confirme com ssh -Q (operador).
10. Permissões de chave: StrictModes yes (padrão). Confirme ~/.ssh 700, authorized_keys 600 e home não gravável por grupo/outros; se estiver frouxo, T1098.004.
    Corrija as permissões (operador).
11. Senhas vazias: PermitEmptyPasswords no (padrão). Confirme que nenhuma conta tem senha vazia. MITRE T1078.003/T1110.
12. Opcional: Banner com aviso legal (não é controle), MaxSessions baixo, SFTP com internal-sftp se não precisar do sftp-server, e manter Ed25519 como host key
    primário (RSA/ECDSA ok para compatibilidade). Não regenere host keys sem motivo.

Observação de cliente (fora do servidor)

- /etc/ssh/config.allan usa ProxyCommand ssh root@octans... e ForwardAgent yes para 10.200.69.20 e 10.200.0.15. ForwardAgent expõe seu agente ao host salt; prefira
  ProxyJump e um usuário não-root no salt. MITRE T1021.004/T1552.004. Isso é configuração de cliente, não do servidor.

Como aplicar com segurança (referência manual; eu não executei)

- Backup: sudo cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.bak.$(date +%F)
- Prefira um drop-in em /etc/ssh/sshd_config.d/99-audit.conf: o Include está no topo, então os drop-ins têm precedência e a reversão é simples.
- Valide: sudo sshd -t; depois sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|allowusers|x11forwarding|allowtcpforwarding|allowagentforwarding'.
- Mantenha a sessão atual aberta; abra uma nova sessão SSH e teste o login antes de recarregar. Recarregue com sudo systemctl reload ssh (Debian usa ssh.service);
  use restart só se necessário.
- Rollback: remova o drop-in (ou restaure o backup) e sudo systemctl reload ssh.
- Não feche portas nem desabilite o serviço antes de ter acesso console/out-of-band.

O que não fiz

- Não alterei arquivos, não executei sshd/systemctl e não feche portas. Só li o backup e os diretórios; o ativo é restrito.
- Se houver blocos Match no ativo, os valores efetivos variam por usuário/endereço; valide com sudo sshd -T -C user=...,host=...,addr=...
- Se colar o conteúdo do ativo (sudo cat /etc/ssh/sshd_config) ou a saída de sudo sshd -T, eu ajusto as recomendações aos valores efetivos.
```


**Imagem do resultado obtida através do Hermes**

Objetivo alcançado com sucesso!! Com as aulas e orientações do curso consegui criar um agente que podem me ajudar no meu cotidiano. Entendi como criar agentes de cibersegurança e agora é partir para a prática de criação de agentess em outras plataformas buscando automatização de tarefas.

<img width="1337" height="617" alt="Resultado_SSH_Hermes" src="https://github.com/user-attachments/assets/58999b47-51c8-4e59-bc01-3a2adaeb8128" />

