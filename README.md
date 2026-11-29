<!-- Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License. -->

# Local Network Scanner

[![Source v1.8.1](https://img.shields.io/badge/source-v1.8.1-475569)](https://github.com/p-darksy-r/LocalNetworkScanner/tree/v1.8.1)
[![QA v1.4.0](https://img.shields.io/badge/QA-v1.4.0-2563eb)](https://github.com/p-darksy-r/LocalNetworkScanner/tree/v1.4.0)
![Windows](https://img.shields.io/badge/Windows-x64%20%7C%20ARM64-0078d4)
[![License: MIT](https://img.shields.io/badge/license-MIT-0f766e)](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/LICENSE)

[CI](https://github.com/p-darksy-r/LocalNetworkScanner/actions/workflows/ci.yml) · [Releases](https://github.com/p-darksy-r/LocalNetworkScanner/releases) · [Instalação](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/docs/INSTALLATION.md) · [MSIX/Store](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/docs/MSIX.md) · [Privacidade](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/PRIVACY.md) · [Segurança](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/SECURITY.md) · [Code signing policy](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/CODE_SIGNING_POLICY.md) · [Limites técnicos](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/docs/TECHNICAL_LIMITS.md)

Scanner de redes locais para Windows com uma UI WPF simples, uma CLI para automação, diagnósticos acionáveis e topologia opcional. O programa separa observações diretas, dados fornecidos pela infraestrutura e inferências, para que um resultado provável nunca seja apresentado como facto confirmado.

> **Estado de distribuição:** o repositório é público, mas todos os binários publicados atualmente continuam sem assinatura Authenticode. A `v1.8.1` é a tag de código-fonte mais recente e não possui GitHub Release nem novos assets; a `v1.4.0` continua a ser a prerelease de QA mais recente, com o título histórico `Private QA (NotSigned)`. Atualmente nenhuma release está marcada como `Latest` e nenhuma deve ser tratada como distribuição de produção.
>
> Em 27-08-2026, a SignPath informou por escrito que este projeto seria provavelmente problemático para o programa gratuito SignPath Foundation devido à sua natureza de scanner de rede e enumeração de portas/serviços, recomendando não submeter o estado atual. Isto não é uma rejeição formal nem uma aprovação: não existe integração SignPath, nem release assinada pela Foundation. As funcionalidades de diagnóstico permanecem porque são parte legítima do produto; se no futuro for escolhida a SignPath, a via indicada pela própria resposta é uma subscrição regular com certificado próprio. Consulte a [Code signing policy](CODE_SIGNING_POLICY.md) e o [guia técnico de assinatura](docs/SIGNING.md).
>
> O `main` também contém agora uma infraestrutura **MSIX em preparação**, separada das releases GitHub: `PrivateTest` usa um certificado autoassinado apenas para sideload interno autorizado; `Store` gera um candidato sem assinatura com a identidade que vier a ser atribuída pelo Partner Center. Ainda não existe uma publicação Microsoft Store, e o certificado de teste não torna os EXE/ZIP/instaladores publicamente confiáveis.

![Janela principal com inventário de dispositivos demonstrativos](docs/images/main-window-current.png)

![Topologia opcional hierárquica com dados demonstrativos](docs/images/topology-window-current.png)

_Imagens geradas com dados sintéticos; não expõem endereços nem identificadores de uma rede real._

## Escolher o download

Cada release disponibiliza uma versão para computadores x64 e outra para Windows ARM64:

| Formato | Ficheiro | Quando usar |
| --- | --- | --- |
| **Instalador** | `LocalNetworkScanner-<versão>-<arquitetura>-setup.exe` | instalação por utilizador, entrada no menu Iniciar, desinstalador e atalho opcional |
| **Portátil** | `LocalNetworkScanner-<versão>-<arquitetura>.zip` | execução sem instalação; extraia primeiro o ZIP e abra `LocalNetworkScanner.exe` |

Os dois formatos incluem a UI, a CLI e o runtime .NET necessário. O instalador não pede privilégios administrativos no fluxo normal, não instala drivers ou serviços e não altera o `PATH`.

Além dos quatro downloads, a release inclui os checksums individuais e combinado, `SIGNING-STATE.txt`, `VALIDATION-ATTESTATION.json` e o SBOM SPDX 2.2: ao todo, um contrato exato de 12 assets verificáveis.

Antes de descarregar, consulte a [Code signing policy](CODE_SIGNING_POLICY.md). Nenhum download atual está assinado pela SignPath Foundation; o nome `Private QA` nas prereleases existentes descreve a finalidade original de QA, não a visibilidade atual do repositório público.

### Compatibilidade e validação

| Alvo | Estado |
| --- | --- |
| Runner Windows hospedado x64 | CI executa a verificação integral; o sistema operativo exato fica registado em cada run e não é apresentado como prova de Windows 11 físico |
| Windows 11 x64 | exige QA separado numa máquina ou VM Windows 11 real antes de uma release estável; build num runner Windows Server não substitui esta evidência |
| Windows 11 ARM64 | CI e release exigem build, testes e smoke num runner Windows ARM64 nativo; o cross-build isolado deixou de contar como validação |
| Windows 10 | o .NET 10 limita o suporte atual a edições LTSC/Enterprise compatíveis; consulte a [matriz oficial da Microsoft](https://learn.microsoft.com/dotnet/core/install/windows#supported-versions) |

Os executáveis são self-contained, mas não são NativeAOT. Algumas bibliotecas internas podem ser extraídas temporariamente pelo runtime quando a aplicação arranca.

### Aviso de assinatura

Os artefactos históricos da `v1.2.0` e as prereleases de QA existentes estão **sem assinatura Authenticode (`NotSigned`)**. O Microsoft Defender SmartScreen pode apresentar um aviso de reputação e o Smart App Control ou uma política empresarial pode bloquear completamente o arranque com o código `4551`. Antes de executar:

1. não use a `v1.2.0` como build de produção; aguarde uma release cujo `SIGNING-STATE.txt` indique `Authenticode: Signed`;
2. compare o SHA-256 com `SHA256SUMS.txt` ou com o ficheiro `.sha256` adjacente;
3. não execute o ficheiro se o hash for diferente.

```powershell
$file = '.\LocalNetworkScanner-<versão>-win-x64.zip'
(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
```

Um checksum deteta alterações relativamente ao ficheiro publicado, mas não substitui uma assinatura de código. O código `4551` acontece antes de a aplicação arrancar e, por isso, não pode ser corrigido pela própria UI depois do bloqueio. Não desative a proteção: use uma release assinada por um publisher autorizado ou peça ao administrador da rede para avaliar a aplicação. Consulte o [guia específico de Windows App Control](docs/APP_CONTROL.md), o [guia de assinatura](docs/SIGNING.md) e o [guia de instalação](docs/INSTALLATION.md).

## Início rápido

1. Abra `LocalNetworkScanner.exe`.
2. Escolha a interface IPv4 e confirme o intervalo CIDR.
3. Use **Rápido** para uma primeira passagem ou **Normal** para o inventário recomendado e inicie com o ícone de reprodução (`Alt+I`). O único ícone de tema no cabeçalho alterna entre **Claro** e **Escuro**; a alteração é imediata e fica guardada localmente.
4. Analise a lista de dispositivos; abra **Topologia** apenas quando quiser explorar o mapa do mesmo scan. O ícone de informação abre **Sobre** (`F1`) e o ícone de saída fecha a aplicação através das mesmas confirmações do `Alt+F4`. `F5` também inicia o scan, `Alt+C` cancela-o e `Esc` limpa a pesquisa focada ou cancela um scan ativo; na janela da topologia, `Esc` fecha apenas essa janela.

Abrir **Parâmetros técnicos personalizados** apenas mostra os valores. Estes só substituem o perfil depois de ativar explicitamente **Usar definições personalizadas**; o contador indica quantas substituições estão efetivamente ativas.

Comece com um intervalo pequeno e use o perfil **Avançado** apenas quando precisar de mais portas e detalhe. Utilize a aplicação somente numa rede própria ou explicitamente autorizada.

### Encontrar um dispositivo nos resultados

Prima `Ctrl+F` e escreva parte do IP, do nome DNS, do alias ou do nome amigável. Pode combinar termos de campos diferentes. Por exemplo, `atelier 192.168.1.` encontra dispositivos que correspondam aos dois termos. O filtro escolhido, como **Favoritos** ou **Risco alto**, também se aplica.

Pode colar um MAC completo como `02:AB:CD:34:56:78`, `02-AB-CD-34-56-78`, `02AB.CD34.5678` ou `02ABCD345678`. Maiúsculas e minúsculas são equivalentes. Para encontrar, por exemplo, os dispositivos com um serviço apresentado como `IPP` no separador **Serviços**, escreva `ipp`; a pesquisa também aceita parte do nome. A lista e a contagem acompanham os serviços identificados durante o scan. Use `Esc` na caixa ou o botão **×** para limpar e começar logo a escrever outra pesquisa.

Para copiar o IP ou o MAC, clique com o botão direito na linha do equipamento. Com o teclado, coloque o foco numa célula da linha e prima `Shift+F10`.

### Exportar a lista visível para CSV

Na grelha de dispositivos, aplique a pesquisa ou um filtro e clique no cabeçalho da coluna pela qual quer ordenar. O botão **CSV** indica quantos dispositivos vai exportar. O ficheiro inclui **todas as linhas que passam o filtro**, mesmo as que exigem deslocação vertical, pela ordem da grelha. Não depende da linha selecionada. Se o filtro não mostrar dispositivos, o botão fica desativado.

Para exportar todo o inventário, limpe a pesquisa e os filtros antes de clicar em **CSV**. Esta regra aplica-se à janela da aplicação; a exportação CSV da CLI continua a incluir todo o resultado. O CSV não é um ficheiro anónimo: reveja as linhas e os campos antes de o partilhar.

### Reabrir um scan sem estar ligado à rede

1. Depois de um scan, use **JSON** para guardar o relatório de inventário completo. O **relatório de suporte** contém apenas estatísticas e não pode ser reaberto como inventário.
2. Mais tarde, copie o ficheiro para uma pasta local e use **Abrir inventário JSON** (`Ctrl+O`). A aplicação apresenta os dispositivos em modo de leitura. Endereços, serviços e estados «online» referem-se ao momento do scan guardado.
3. Use a pesquisa e os filtros normalmente. Para consultar o mapa, clique em **Abrir topologia**: os nós, as ligações e a evidência vêm do ficheiro. Não é iniciado um scan nem são abertos os endereços nele contidos.
4. Para guardar o mapa completo noutro formato, use **GraphML** na janela da topologia. A exportação conserva as ligações e a evidência do ficheiro, mesmo que um filtro esteja a ocultar parte do mapa. Para guardar apenas a vista apresentada, use **PNG**.
5. Escolha **Voltar ao modo de scan**. Se já havia um scan aberto, regressa à lista, ao mapa, aos filtros, à ordenação e ao dispositivo que tinha selecionado. Pode consultar vários JSON seguidos sem perder essa vista nem as notas por guardar. A aplicação não inicia outra pesquisa e não altera o JSON.

A vista anterior permanece **apenas na memória desta sessão**. Regressar ao scan recupera os rascunhos de alias, notas e favoritos; para os conservar depois de fechar a aplicação, use a ação habitual de guardar.

São aceites relatórios completos do **schema v8**, incluindo resultados parciais. Um JSON inválido ou de uma versão incompatível não substitui o inventário aberto. Consulte os [limites da leitura offline](docs/TECHNICAL_LIMITS.md#consulta-offline-de-inventários).

**O JSON aberto não é um destino de exportação.** No Windows, a app reconhece o ficheiro mesmo que seja escolhido através de um *hard link*, de uma junção de pastas ou de um nome curto 8.3, quando disponível. A proteção é partilhada pelo inventário, pela topologia (incluindo PNG) e pela comparação: protege tanto o JSON principal como os ficheiros **Antes** e **Depois** já comparados. Uma cópia independente com os mesmos bytes não é o original e pode ser usada como destino.

A app guarda o identificador do ficheiro e do volume no momento da leitura. Só durante a exportação impede a escrita e a substituição das origens verificadas. Se uma origem tiver sido movida ou substituída, ou se o sistema de ficheiros não permitir confirmar a identidade, a exportação é cancelada sem gravar. Volte a abrir o inventário, repita a comparação ou feche a vista que já não utiliza. Para um relatório de suporte, prefira um novo nome: também usa `.json`, mas não é um inventário. [Como o Windows identifica ficheiros](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info).

### Comparar dois scans guardados

1. Abra **Comparar inventários JSON** (`Ctrl+Shift+O`). Não precisa de iniciar um scan nem de fechar o inventário que está a consultar.
2. Em **Antes**, escolha o JSON de referência. Em **Depois**, escolha o segundo inventário e clique em **Comparar**. Se a ordem estiver invertida, use **Trocar Antes e Depois** e volte a comparar. Use os relatórios completos de inventário (schema v8), não os relatórios de suporte.
3. Consulte os dispositivos que **apareceram**, **desapareceram**, **mudaram** ou ficaram **sem alteração**. Selecione um dispositivo alterado para ver os valores **Antes** e **Depois**.

A comparação mostra diferenças de endereço, nome, fabricante, modelo, firmware, portas e serviços observados. Se os relatórios tiverem essa informação, também mostra mudanças na VLAN, na porta do switch ou no ponto de acesso Wi-Fi registados. Latência, notas pessoais ou uma lista de portas que apenas mudou de ordem não contam como alterações.

Por exemplo, se uma impressora passar de `192.168.1.20` para `192.168.1.45` e mantiver um MAC único, aparece como **alterada**, com os dois IPs. Se o mesmo IP surgir com **dois MACs válidos diferentes**, o IP por si só não une os registos. A comparação indica se a associação foi feita por MAC ou apenas por IP.

**Pesquisar na comparação:** prima `Ctrl+F` e escreva o IP, MAC, nome, fabricante ou modelo. Todos os termos têm de corresponder ao mesmo dispositivo, mas podem vir de lados diferentes: `192.168.1.20 impressora` encontra o IP antigo mesmo que o nome «impressora» só apareça no segundo scan. A pesquisa combina-se com o filtro de estado; **×** ou `Esc` limpa o texto sem mudar o filtro. Clique em **IP antes** ou **IP depois** para ordenar numericamente (por exemplo, `.2`, `.10`, `.100`). O CSV respeita a pesquisa e essa ordenação.

«Desapareceu» significa **não observado no segundo ficheiro**, não que o dispositivo esteja desligado. Diferenças no intervalo, no perfil ou na conclusão dos scans também podem explicar ausências e serviços que só aparecem de um lado. A comparação é local e não altera os ficheiros, o scan aberto nem as notas por guardar.

#### Exportar as diferenças visíveis para CSV

Na janela de comparação, escolha um filtro, ordene os dispositivos clicando no cabeçalho de uma coluna e use o botão **CSV (N)**. O número indica quantos dispositivos com diferenças serão exportados, incluindo os que estão fora do ecrã. A ordem é a da grelha. **Sem alteração** nunca entra no CSV, mesmo no filtro **Todos os dispositivos**. Quando não há diferenças visíveis, o botão fica desativado.

O ficheiro usa UTF-8, separador `;` e nomes de colunas estáveis em inglês. Cada linha identifica o dispositivo e o campo (`Field`), com o valor anterior em `Before` e o posterior em `After`:

- **Alterado:** uma linha por campo diferente. Para a impressora do exemplo, as duas células contêm `192.168.1.20` e `192.168.1.45`. Para portas, serviços e nomes mDNS, contêm apenas as entradas removidas e acrescentadas, sem a abreviação da pré-visualização.
- **Apareceu ou desapareceu:** uma linha `Presence`. O lado em que o dispositivo foi observado contém `Observed`; o outro fica vazio.

Este CSV é um relatório de diferenças, não um inventário completo nem um ficheiro para reabrir na aplicação. Pode conter IPs, MACs e nomes de dispositivos: reveja-o antes de o partilhar.

### Abrir a build local sem procurar em `bin` ou `artifacts`

Num checkout do projeto, abra a pasta [`app`](app) e faça duplo clique em **`Abrir Local Network Scanner.cmd`**. O ponto de entrada deteta x64/ARM64, valida versão, arquitetura, fontes e SHA-256 e mantém `app\LocalNetworkScanner.exe` sincronizado com o checkout atual. Não faz `git pull` nem procura versões remotas. A primeira utilização, ou uma alteração do código, compila no modo rápido e valida o payload antes de o abrir; as seguintes reutilizam imediatamente a cópia atual.

Também pode atualizar a pasta sem abrir e executar primeiro o gate completo:

```powershell
.\scripts\update-local-app.ps1
```

O executável e o manifesto gerados são ignorados pelo Git: esta pasta é uma conveniência local, não uma release, e não cria nem simula uma assinatura Authenticode. A publicação self-contained desta conveniência usa apenas `artifacts\local-app` e nunca altera ZIPs, instaladores ou candidatos em `artifacts\release`; o modo completo continua a usar os diretórios normais do gate de build/teste. Se o Windows devolver `4551`, não desative a política; consulte o [guia de App Control](docs/APP_CONTROL.md).

## O que o diferencia

- **Resultados honestos:** cada relação de topologia preserva origem, confiança e evidência.
- **UI acessível e adaptável:** comandos óbvios usam ícones compactos, mas preservam tooltip, nome de automação, navegação por teclado, alvos de 40 px e feedback para leitores de ecrã; a configuração recolhe durante o scan e os painéis ajustam-se ao espaço disponível.
- **Tema à escolha:** um único ícone compacto alterna entre **Claro** e **Escuro** sem reiniciar a aplicação; o tooltip, o nome de automação e o glyph indicam sempre a ação seguinte. A paleta é aplicada também à topologia e a escolha fica guardada localmente. O Alto Contraste do Windows mantém prioridade.
- **Português e inglês:** a interface suporta `pt-PT` e `en-US`. Abra **Sobre** pelo ícone de informação (`F1`) para escolher o idioma; a preferência é guardada e a troca atualiza janelas abertas, opções, diagnósticos e mensagens sem alterar dados descobertos.
- **Informação transparente:** a janela Sobre apresenta versão, autoria, copyright, runtime, arquitetura, licença e limites de confiança sem obrigar o utilizador a procurar esses dados nos ficheiros.
- **Lista de dispositivos.** Pesquise pelo alias, nome amigável ou hostname DNS. Ao estreitar o painel, a grelha liberta colunas fixas para poder consultar os serviços e a topologia à direita. Em janelas baixas, use a barra vertical da janela para chegar aos resultados e a do painel de diagnósticos para percorrer as mensagens.
- **Topologia a pedido:** o mapa abre numa janela separada sem repetir ou alterar o scan.
- **Diagnósticos pesquisáveis:** códigos `LNS-*` distinguem entrada, rede, dispositivo e falhas internas.
- **Degradação visível:** se o Windows não disponibilizar o baseline ARP, `LNS-NET-011` explica por que a confirmação ARP ficou desativada sem invalidar ICMP/TCP/multicast.
- **Três profundidades:** Rápido, Normal e Avançado para utilizadores com necessidades diferentes.
- **Personalização explícita:** consultar opções técnicas não altera o scan; ativação, contagem e reposição dos valores do perfil permanecem visíveis.
- **Impacto antes de executar:** uma estimativa conservadora agrega endereços, tentativas TCP e probes de serviço, assinala o tráfego adicional do Nmap e reúne os consentimentos aplicáveis num único diálogo antes de uma carga alta ou extrema.
- **Identidade por evidências:** fabricante, modelo, nome, firmware e serial são fundidos com origem e confiança, sem confundir anúncios com factos autenticados.
- **Descoberta multicamada:** ICMP ligado à interface escolhida, TCP, ARP, mDNS/DNS-SD com endpoints SRV, SSDP/UPnP, WS-Discovery, NetBIOS, SNMP opcional e Nmap local opcional.
- **Inventário útil:** IP, hostname, MAC, titular IEEE separado da marca identificada, modelo, latência, portas, serviços, protocolos observados e risco heurístico.
- **Metadados protegidos:** alias, notas e favoritos só são editáveis num resultado que possa ser guardado, não são sobrescritos por uma atualização da mesma linha e iniciar outro scan, limpar resultados ou fechar pede confirmação se existirem alterações por guardar.
- **Dados locais:** histórico, preferências, metadados e o registo técnico limitado de uma falha fatal permanecem no computador.
- **Suporte com privacidade:** a CLI pode gerar um diagnóstico agregado sem identificadores da rede.
- **UI e CLI:** utilização visual para o dia a dia e exportação automatizável para fluxos técnicos.

## Perfis de scan

| Capacidade | Rápido | Normal | Avançado |
| --- | :---: | :---: | :---: |
| ICMP, TCP, ARP e descoberta multicast | Sim | Sim | Sim |
| Portas TCP | essenciais | serviços comuns | `1-1024` e catálogo adicional |
| NetBIOS | Não | Sim | Sim |
| Descrição UPnP segura | Não | Sim | Sim |
| Probes leves e banners | Não | Sim | Sim |
| Identidade SNMP v2c | opt-in | opt-in | opt-in |
| Nmap instalado localmente | Não | Não | opt-in |
| Tolerância de timeout | menor | equilibrada | maior |
| Utilização recomendada | primeira passagem | inventário habitual | diagnóstico autorizado e dirigido |

As opções técnicas da UI só substituem partes do perfil quando **Usar definições personalizadas** está ativado. Abrir ou fechar o painel não muda o comportamento; **Repor valores do perfil** elimina as substituições técnicas. Antes de iniciar, a aplicação calcula uma estimativa de carga: não prevê duração, mas torna explícito o máximo de tentativas nativas por endereços/portas/probes e exige confirmação para níveis altos ou extremos. A identidade SNMP v2c e a topologia SNMP são independentes e permanecem desativadas até o utilizador fornecer explicitamente uma community. A integração Nmap só fica disponível no perfil Avançado, usa um `nmap.exe` instalado separadamente, executa tráfego adicional no seu próprio orçamento e nunca é descarregada ou incluída pelo projeto. Os avisos de carga, SNMP sem cifragem e Nmap são reunidos num único pedido de consentimento.

Os três perfis começam pela mesma combinação de ICMP, TCP, ARP e descoberta multicast e pelas mesmas portas de descoberta. Normal e Avançado aumentam o tempo disponível e enriquecem apenas os alvos já confirmados com mais portas, nomes e identidade; não representam uma garantia matemática de encontrar mais dispositivos. Um inventário é temporal: telemóveis em suspensão, multicast perdido, limites de respostas, firewall e alterações entre segundos podem mudar a contagem. Na v1.4.0, ICMP, TCP e ARP começam em paralelo. Uma entrada preexistente `Reachable` conta como alcance recente; uma entrada `Stale` só volta a contar depois de uma resolução ARP dirigida e de uma segunda leitura nativa `Reachable`, sem `IsUnreachable` e com o mesmo MAC. Isto corrige a diferença 5 → 4 causada pela primeira passagem aquecer a cache sem transformar um MAC antigo em prova de vida.

## Funcionalidades

| Área | Informação apresentada | Origem ou limite principal |
| --- | --- | --- |
| Identidade | IP, hostname, NetBIOS, MAC, titular IEEE, fabricante, modelo, nome anunciado, firmware, serial, serviços/endpoints DNS-SD, fonte e confiança | UPnP, DNS-SD, SNMP e Nmap são evidências não autenticadas ou dependentes da configuração; campos podem ficar desconhecidos ou conflituosos |
| Disponibilidade | latência e métodos de descoberta | ICMP, TCP, ARP novo/resposta direta ou um vizinho `Reachable` atual/revalidado confirmam o alvo; uma entrada preexistente que continue `Stale` ou inválida permanece apenas passiva |
| Portas e serviços | portas TCP abertas, nome provável, resposta leve e estado TLS verificado | uma porta convencional não prova cifragem; não existe autenticação, exploração ou inspeção profunda |
| Protocolos | ICMP, ARP, TCP e protocolos associados às respostas observadas | não é uma captura nem uma contagem de pacotes |
| Equipamento | tipo, sistema operativo provável e risco | classificação heurística, nunca identificação garantida |
| Wi-Fi | SSID, BSSID, canal, rádio e percentagem de sinal local | sinal do computador para o access point, não de cada dispositivo |
| VLAN | configuração exposta pelo adaptador ou evidência inequívoca do switch | não captura tags 802.1Q |
| Camada 2 | alcance direto quando existe evidência ARP ativa ou um vizinho atual/revalidado em estado `Reachable` | uma entrada passiva/`Stale` não basta e o resultado não confirma o switch físico |
| Histórico | novo, alterado, visto anteriormente, favorito, alias e notas | snapshots locais; MACs aleatórios podem mudar a identidade |
| Ações | copiar dados, abrir endpoints e Wake-on-LAN | execute apenas ações autorizadas e confirme o alvo |
| Infraestrutura | switch/AP, porta, interface, VLAN/PVID, AP e RSSI por cliente quando o controlador os fornece | a evidência é opcional, associada por IP/MAC e conserva confiança/proveniência; sem telemetria permanece indeterminada |
| Exportações | JSON schema v8, CSV UTF-8, HTML, GraphML e relatório de suporte agregado | JSON/CSV/HTML preservam a origem da evidência MAC e a telemetria de infraestrutura; os relatórios de inventário incluem identidade e endpoints mDNS/DNS-SD e são sensíveis, enquanto o relatório de suporte exclui identificadores |

### Base IEEE incorporada e offline

A aplicação inclui uma snapshot comprimida de MA-L, MA-M, MA-S e IAB: **58 166 linhas oficiais na snapshot de 2026-08-12 e 58 163 prefixos únicos depois da normalização**. A identificação funciona sem Internet e usa correspondência pelo prefixo mais específico, na ordem `/36 → /28 → /24`. O registo CID não é usado como fabricante de MACs globais.

A atualização pela IEEE é opcional e só começa quando o utilizador escolhe **Verificar atualização IEEE**. Não existe telemetria nem envio do inventário durante essa operação. A aplicação apresenta o titular registado do prefixo, não garante o fabricante físico: atribuições `Private`, MACs locais/aleatórios, virtualização, componentes OEM e blocos partilhados podem permanecer desconhecidos ou identificar apenas a interface.

Consulte [Base de entidades MAC](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/docs/VENDOR_DATABASE.md) para fontes, contagens e limites. Os dados IEEE não são licenciados sob MIT. O facto de o repositório e alguns assets estarem publicamente acessíveis não constitui uma licença nem resolve a incerteza de redistribuição. Uma futura release assinada/estável fica bloqueada até existir autorização ou clarificação escrita aplicável da IEEE e confirmação de compatibilidade com as condições do serviço de assinatura. Consulte [THIRD_PARTY_NOTICES.md](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/THIRD_PARTY_NOTICES.md).

## Topologia opcional

O scan termina sempre na lista de dispositivos. Quando existe um mapa, o botão com ícone **Abrir topologia** abre uma janela própria; os comandos por ícone mantêm nomes acessíveis e tooltips, e `Esc` fecha a janela sem alterar o inventário. A topologia inclui:

- zoom com botões e percentagem visíveis, pan, enquadramento automático e vista a 100%;
- seleção sincronizada com o inventário;
- tabela alternativa para teclado, leitores de ecrã e consulta exata da evidência;
- filtros de infraestrutura, clientes e alertas que preservam o caminho de contexto até ao nó correspondente;
- distinção visual entre relações observadas, fornecidas e inferidas;
- exportação PNG e GraphML. Se a gravação de um PNG falhar, o ficheiro que ia substituir mantém-se intacto;
- enriquecimento LLDP quando um switch autorizado o disponibiliza.

Para localizar um nó, prima `Ctrl+F` no mapa e introduza o IP, nome ou MAC. Os quatro formatos de MAC aceites na lista também funcionam aqui, incluindo em pesquisas combinadas com o IP. Prima `Enter` na caixa para percorrer os nós visíveis ou `F3` a partir do mapa. Se alterar o filtro **Mostrar**, o texto mantém-se e a próxima pesquisa usa o novo conjunto de nós.

A integração de topologia SNMP v2c é opt-in e consulta somente o switch gerido indicado pelo utilizador. Pode recolher identidade do switch, FDB Bridge/Q-BRIDGE, porta/interface, mapeamento VLAN→FDB, PVID e vizinhos LLDP. Uma opção separada pode consultar MIB-II/ENTITY-MIB nos dispositivos encontrados para obter fabricante, modelo, revisões e serial; não tenta communities e não guarda a community fornecida.

Uma entrada FDB confirma apenas que a bridge aprendeu o MAC. Não prova ligação física direta: a porta pode ser de acesso, uplink, trunk, access point, stack ou bridge remota. Observações ambíguas são preservadas em vez de serem reduzidas a uma conclusão falsa. SNMPv3, descoberta automática de switches e topologias multi-switch ainda não são suportados.

O núcleo inclui um contrato de provedores somente leitura (`IInfrastructureProvider`) para integrar controladores como UniFi sem acoplar credenciais ou endpoints à aplicação. Nesta versão, a FDB SNMP existente é materializada automaticamente como evidência e a integração UniFi fica preparada, mas não é apresentada como suportada até existir um endpoint/API testado. Nenhuma credencial é persistida ou incluída por este contrato; uma implementação futura deve usar armazenamento seguro do Windows e TLS validado.

Consulte o [contrato de provedores de infraestrutura](docs/INFRASTRUCTURE_PROVIDERS.md) para os limites e requisitos de uma integração futura.

Leia os [limites técnicos completos](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/docs/TECHNICAL_LIMITS.md) antes de interpretar ou partilhar o mapa.

## Diagnósticos e códigos de erro

Um diagnóstico inclui código, categoria, severidade, mensagem/apresentação localizada (pt-PT ou en-US), ação recomendada e contexto sanitizado:

| Prefixo | Origem provável |
| --- | --- |
| `LNS-USR-*` | opção, intervalo ou configuração que o utilizador pode corrigir |
| `LNS-NET-*` | interface, conectividade, firewall ou política da rede |
| `LNS-DEV-*` | resposta ou identidade inválida/desconhecida de um dispositivo |
| `LNS-APP-*` | ficheiro, acesso ou falha inesperada da aplicação |
| `LNS-REL-*` | build, assinatura e publicação das releases GitHub |
| `LNS-MSX-*` | certificado, manifesto, pacote ou bundle MSIX |

Um aviso de fabricante ou dispositivo desconhecido não significa que o scan falhou. O catálogo público documenta 32 códigos da aplicação/scan, 10 códigos de release, 6 códigos MSIX e os exit codes da CLI: [Códigos de erro e diagnóstico](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/docs/ERROR_CODES.md).

Ao pedir suporte, partilhe o código, a versão, a arquitetura e passos mínimos de reprodução. A CLI pode criar um relatório agregado concebido para esse fim:

```powershell
LocalNetworkScanner.Cli.exe scan --cidr 192.168.1.0/24 --support .\support.json
```

Esse relatório omite IPs, MACs, nomes de interface/host/switch, SSIDs, aliases, notas, alvos e contexto bruto dos diagnósticos. Inclui apenas versão/ambiente, contagens, capacidades e códigos agregados. Reveja ainda assim o ficheiro antes de o partilhar. As exportações de inventário contêm identificadores, mesmo quando o CSV inclui apenas as linhas filtradas.

Uma falha fatal da UI cria, quando possível, um registo técnico local em `%LOCALAPPDATA%\LocalNetworkScanner\logs\app.log`. O ficheiro é limitado a 512 KiB, roda para `app.previous.log` e exclui mensagens da exceção, argumentos, alvo/contexto do diagnóstico, credenciais e identificadores de rede. Partilhe-o apenas depois de o rever; o encerramento fatal não tenta voltar a guardar preferências num estado potencialmente inconsistente.

## Privacidade e utilização responsável

O projeto não envia o inventário nem telemetria para um serviço do Local Network Scanner. Um scan comunica diretamente com a rede escolhida; a atualização opcional das listagens IEEE e os links externos são ações explícitas. A atualização não envia MACs, IPs, inventário, SSID ou topologia.

A [política de privacidade completa](PRIVACY.md) descreve comunicações iniciadas pelo utilizador, dados locais, terceiros, retenção e eliminação. Em resumo: **This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.**

O histórico é guardado em:

```text
%LOCALAPPDATA%\LocalNetworkScanner\snapshots
```

Preferências, metadados, o registo técnico rotativo de uma falha fatal e uma atualização opcional da base IEEE também ficam sob `%LOCALAPPDATA%\LocalNetworkScanner`. A versão portátil usa a mesma localização: “portátil” descreve a distribuição sem instalador, não um modo sem dados locais.

JSON, CSV, HTML, GraphML e snapshots podem revelar IPs, MACs, hostnames, fabricante/modelo, firmware, serial, portas, serviços, SSIDs e topologia. Guarde-os com controlo de acesso e não os anexe diretamente a uma issue pública.

SNMP v2c não cifra a community. Use-o apenas numa rede de gestão confiável, com autorização, e nunca coloque credenciais em argumentos partilhados, logs, screenshots, relatórios ou no repositório.

O enriquecimento Nmap é explicitamente opt-in, limitado a IPv4 privado e TCP Connect/version-light, sem NSE, deteção de SO privilegiada ou raw sockets. A autodeteção procura apenas instalações locais em `Program Files`; não executa entradas do `PATH`, caminhos UNC ou device paths. Um caminho explícito é validado como `nmap.exe` local existente e mostrado antes da confirmação. Produtos de serviço, como OpenSSH ou IIS, permanecem banners/resumos e nunca são promovidos a modelo físico. O projeto não instala nem redistribui Nmap/Npcap; isso evita introduzir drivers, elevação e obrigações de redistribuição sem uma licença OEM adequada.

## Limitações importantes

- Não existe captura de pacotes, inspeção profunda de tráfego ou exploração de serviços.
- Um equipamento pode bloquear ICMP e continuar acessível por TCP, ARP ou multicast.
- O sinal Wi-Fi pertence à ligação local do computador, não aos clientes remotos.
- A VLAN pode vir do adaptador local ou de dados inequívocos do switch; não é descoberta universal por dispositivo.
- Só uma observação ARP posterior ao baseline, uma resposta ARP direta sem entrada prévia ou um vizinho atual/revalidado apresentado como `Reachable` sustenta a inferência moderada de segmento L2. A resolução dirigida usa `SendARP`: o projeto não limpa a tabela inteira nem chama `ResolveIpNetEntry2`, mas o Windows pode atualizar ou invalidar a entrada alvo. Uma entrada que continue `Stale` não torna um host online e o resultado não identifica o switch físico.
- O titular IEEE do prefixo, o fabricante físico, o tipo de equipamento, o sistema operativo e o risco não são identificações garantidas.
- Multicast pode ser bloqueado por firewall, isolamento Wi-Fi, VLANs ou políticas da rede. SSDP, WS-Discovery e mDNS repetem transmissões iniciais dentro de um orçamento comum e limitado, mas não garantem resposta; um endereço apenas anunciado dentro de mDNS não cria um dispositivo online sem evidência direta do remetente.
- SSDP/UPnP, mDNS/DNS-SD, WS-Discovery, SNMP e os banners Nmap são declarações do equipamento e podem ser incompletos, antigos ou forjados; a UI preserva origem, confiança e conflitos.
- Nenhuma combinação de protocolos garante marca/modelo para todos os dispositivos: muitos não publicam metadados, usam MAC local, bloqueiam gestão ou ficam atrás de routers/APs.
- Os resultados são um retrato temporal, não monitorização contínua.
- O suporte ARM64 só é considerado validado quando o job nativo `windows-11-arm` conclui build, testes e smoke; um cross-build local isolado não satisfaz esse gate.
- Builds locais e as prereleases de QA publicadas atualmente estão `NotSigned`; não existe ainda uma release de produção assinada. Uma release pública futura só poderá declarar `Signed` depois de validar todos os executáveis abrangidos, o timestamp e a identidade esperada.

## CLI

Listar interfaces:

```powershell
LocalNetworkScanner.Cli.exe interfaces
```

Executar um scan e exportar todos os formatos:

```powershell
LocalNetworkScanner.Cli.exe scan `
  --interface 1 `
  --cidr 192.168.1.0/24 `
  --profile standard `
  --json .\report.json `
  --csv .\report.csv `
  --html .\report.html `
  --graphml .\topology.graphml `
  --support .\support.json
```

Enriquecimento opcional no perfil Avançado:

```powershell
$env:LNS_SNMP_COMMUNITY = '<community-temporária>'
LocalNetworkScanner.Cli.exe scan --profile advanced --snmp-identity --nmap
Remove-Item Env:LNS_SNMP_COMMUNITY
```

A variável de ambiente evita expor a community nos argumentos do processo. Ainda assim, SNMP v2c transmite-a sem cifragem na rede. `--nmap-path C:\Ferramentas\Nmap\nmap.exe` substitui a autodeteção; o caminho tem de ser local e a aplicação valida primeiro `nmap --version`.

Perfis aceites: `quick`, `standard` e `advanced`; `deep` continua disponível como alias histórico. A especificação de portas aceita listas, intervalos e os aliases `quick`, `top`, `deep` e `all`.

```powershell
LocalNetworkScanner.Cli.exe --help
```

Exit codes:

| Código | Resultado |
| --- | --- |
| `0` | concluído; pode conter avisos não fatais |
| `1` | falha da aplicação |
| `2` | entrada/configuração inválida |
| `3` | falha de rede |
| `4` | falha associada a dispositivo/dados |
| `130` | operação cancelada |

## Desenvolvimento

Requisitos:

- Windows 11, ou uma edição Windows suportada pela matriz atual do .NET 10;
- .NET SDK `10.0.301` ou patch compatível permitido por `global.json`;
- PowerShell 5.1 ou PowerShell 7;
- uma interface IPv4 ativa apenas para testes reais opt-in.

Validação completa:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\check.ps1 -Configuration Release -VerifyFormat
```

O mesmo script é usado localmente e no job x64 do CI. O gate verifica copyright, sintaxe dos scripts PowerShell, contratos sintéticos de release e MSIX, ausência de material de chave privada, restore, build com warnings como erros, uma suite determinística com contagem validada, formatação e smoke da CLI. A suite inclui testes de ida e volta do JSON, de isolamento no modo offline e de correspondência entre CSV e grelha. Os testes automáticos usam loopback e dados sintéticos; scans reais não pertencem ao CI. O job x64 cria e valida ainda um bundle `PrivateTest` x64+ARM64; o job ARM64 valida adicionalmente o pacote e executáveis de forma nativa. Ambos usam certificados efémeros não exportáveis e removem a chave do runner sem publicar os pacotes.

O workflow CodeQL está configurado para analisar C# com consultas `security-extended` no repositório público; o resultado de cada execução deve ser verificado no GitHub e não é substituído por esta afirmação documental. A release restaura metadados de dependências para `win-x64` e `win-arm64`, exige ambos os runtimes e gera/valida um SBOM SPDX 2.2 como evidência separada, sem o confundir com os dez ficheiros instaláveis validados.

Executar a UI:

```powershell
dotnet run --project .\LocalNetworkScanner.Wpf\LocalNetworkScanner.Wpf.csproj
```

Executar a CLI durante o desenvolvimento:

```powershell
dotnet run --project .\LocalNetworkScanner.Cli\LocalNetworkScanner.Cli.csproj -- --help
```

Consulte o [guia de contribuição](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/CONTRIBUTING.md) e a [política de copyright](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/docs/COPYRIGHT_POLICY.md) antes de alterar o projeto.

## Publicar para Windows

Pacotes portáteis self-contained:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\publish-windows.ps1 -RuntimeIdentifier win-x64
powershell -ExecutionPolicy Bypass -File .\scripts\publish-windows.ps1 -RuntimeIdentifier win-arm64
```

Instalador Inno Setup:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1 -RuntimeIdentifier win-x64
```

MSIX interno x64, assinado pelo certificado isolado de QA:

```powershell
.\scripts\new-private-test-certificate.ps1
.\scripts\build-msix.ps1 -Mode PrivateTest -RuntimeIdentifier win-x64
```

Bundle MSIX x64+ARM64 para QA interno:

```powershell
.\scripts\build-msix-bundle.ps1 -Mode PrivateTest
```

Um candidato para a Microsoft Store exige os três valores exatos de **Product identity** reservados no Partner Center e permanece propositadamente sem assinatura local; a Microsoft reassina o pacote aprovado. A Microsoft documenta atualmente onboarding sem taxa quando iniciado em `storedeveloper.microsoft.com`, embora continue a exigir conta, verificação de identidade e certificação. Este canal não assina nem melhora a reputação de executáveis soltos distribuídos pelo GitHub. Consulte o [guia MSIX completo](docs/MSIX.md) antes de confiar o CRT, instalar um pacote de teste ou criar um bundle Store.

O workflow de release é exclusivamente manual: criar ou fazer push de uma tag não inicia uma execução vazia nem apresenta um falso sucesso. Depois de criar uma tag existente `vX.Y.Z` que corresponda à versão em `Directory.Build.props`, faça o dispatch explicitamente contra essa ref — por exemplo, `gh workflow run release.yml --ref vX.Y.Z -f publish_release=true` — apenas para produção assinada. O workflow recusa pedidos executados sobre um branch; antes do build, o preflight confirma que tags lightweight ou anotadas resolvem para o HEAD atual de `main` e apresenta códigos `LNS-REL-*` para configurações ou autorizações ausentes.

O workflow versionado atualmente implementa apenas o backend **Microsoft Artifact Signing por OIDC**. Esse backend não está configurado neste repositório e não deve ser confundido com a avaliação da SignPath Foundation, que não prosseguirá no âmbito gratuito após a orientação recebida. O repositório não contém transporte por GitHub Actions artifact, ação de submissão ou credenciais SignPath; uma eventual subscrição regular exigiria uma integração nova, configuração fornecida pelo serviço e revisão explícita. Em qualquer backend aceite, a chave privada permanece fora do repositório.

No caminho atualmente implementado, os dez ficheiros candidatos atravessam uma **GitHub draft release não publicada**, identificada pelo repositório, run, tentativa, commit, tag, digest canónico e nonce. Não é criado qualquer artefacto de GitHub Actions. Os runners Windows x64 e ARM64 descarregam cada asset autenticado pelo respetivo ID e confirmam nome, estado, tamanho e SHA-256. A API de drafts exige push access mesmo para leitura autenticada; por isso esses dois jobs recebem `contents: write`, mas o checkout não persiste a credencial e a operação chamada é exclusivamente `DownloadCandidate`. Só depois dos dois testes nativos o gate aceita a evidência Base64 limitada a 64 KiB, valida tamanho, hash, UTF-8, JSON e proveniência, troca exclusivamente o `SIGNING-STATE.txt` de `Pending` para `Validated` e adiciona `VALIDATION-ATTESTATION.json` e o SBOM SPDX 2.2. O contrato final tem **12 assets permanentes**.

Imediatamente antes de publicar, o workflow volta a validar tag, visibilidade, ownership e todos os digests; numa falha, apaga apenas a draft que pertence à própria tentativa. Uma execução idempotente aceita uma release já publicada somente depois de verificar o contrato remoto e a tentativa histórica de validação. O modo `PrivateQa/NotSigned` só permite publicação quando a API confirma que o repositório é privado; como o repositório é agora público, esse caminho é recusado antes de gerar ou publicar um novo candidato. As prereleases `Private QA (NotSigned)` já existentes foram criadas anteriormente e continuam sem assinatura. Uma produção assinada pede `make_latest=true` e é aceite apenas depois de dois gates confirmarem que a API `releases/latest` aponta para a mesma tag. Uma eventual subscrição regular SignPath terá de substituir o transporte de entrada por um GitHub Actions artifact verificável pelo conector. Consulte [Windows App Control e erro 4551](docs/APP_CONTROL.md).

A [checklist de release](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/docs/RELEASE_CHECKLIST.md) exige validação num Windows limpo, estado de assinatura explícito, verificação pós-upload e teste nativo por arquitetura antes de considerar o suporte totalmente validado. O [guia de assinatura](docs/SIGNING.md) explica exatamente o que o projeto automatiza e o que exige uma identidade externa do publisher.

## Estrutura do projeto

```text
LocalNetworkScanner.Core/   descoberta, modelos, análise e exportação
LocalNetworkScanner.Cli/    interface de linha de comandos
LocalNetworkScanner.Wpf/    aplicação gráfica Windows
LocalNetworkScanner.Tests/  harness determinístico e smoke WPF
app/                        entrada simples para a build local nativa mais recente
crt/                        certificado público de QA MSIX; nunca contém a chave privada
.github/                    CI, release, propriedade e templates
docs/                       instalação, diagnósticos e limites técnicos
installer/                  instalador por utilizador com Inno Setup
packaging/msix/             manifesto parametrizado e assets x64/ARM64 para MSIX
scripts/                    validação, publish e empacotamento
```

## Suporte, segurança e licença

- Problemas reproduzíveis: [GitHub Issues](https://github.com/p-darksy-r/LocalNetworkScanner/issues)
- Vulnerabilidades exploráveis: [Security Advisory privado](https://github.com/p-darksy-r/LocalNetworkScanner/security/advisories/new)
- Política de segurança: [SECURITY.md](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/SECURITY.md)
- Política de privacidade: [PRIVACY.md](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/PRIVACY.md)
- Code signing policy: [CODE_SIGNING_POLICY.md](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/CODE_SIGNING_POLICY.md)
- Changelog: [CHANGELOG.md](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/CHANGELOG.md)
- Código e assets originais: [MIT](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/LICENSE)
- Dados e materiais de terceiros: [THIRD_PARTY_NOTICES.md](https://github.com/p-darksy-r/LocalNetworkScanner/blob/main/THIRD_PARTY_NOTICES.md)

A licença MIT não abrange nem relicencia a snapshot da IEEE Registration Authority. A presença desses dados não implica certificação, patrocínio ou endorsement pela IEEE.

<!-- Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License. -->
