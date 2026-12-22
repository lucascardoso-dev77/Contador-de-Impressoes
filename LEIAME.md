# Contadores de Impressão

## Rodar no Mac (para testar)

    cd pasta-do-projeto
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python contador_impressao.py

## Gerar o .exe pelo GitHub Actions

1. Crie um repositório **privado** em https://github.com/new (ex.: `contador-impressao`).
2. Instale o GitHub Desktop, adicione a pasta do projeto e clique em **Publish repository**.
   Ele envia também a pasta oculta `.github` (no Finder, Cmd+Shift+. mostra ela).
   A branch precisa se chamar `main`.
3. No site, abra a aba **Actions** > **Empacotar**. O build começa sozinho no envio
   (ou clique em **Run workflow**).
4. Quando ficar verde, abra a execução e baixe **ContadorImpressao-Windows** em *Artifacts*.
5. Descompacte no PC Windows e abra o `ContadorImpressao.exe`.

Observações:
- O .exe não é assinado: o Windows pode mostrar o SmartScreen
  ("Mais informações" > "Executar assim mesmo"). Verifique a política de TI antes.
- Repositório privado consome os minutos gratuitos da conta; Windows e macOS gastam mais.
  Se não precisar do app de Mac, apague o bloco `macos` do `build.yml`.

## Logo
O logo já está embutido no `contador_impressao.py`.

## Impressoras
- Menu **Impressoras > Adicionar**, informe o IP e use **Testar conexão**.
- O SNMP precisa estar ativado na impressora (painel web dela), com a mesma community
  (normalmente `public`), e a porta UDP 161 liberada na rede.
- Só funciona com impressoras acessíveis pela rede (não USB). Unidades em outras cidades
  precisam de VPN/rota até o computador que roda o programa.
- Use IP fixo ou reserva no DHCP.

## Dados
Ficam em `%APPDATA%\ContadorImpressao\contador.db` no Windows. Faça backup desse arquivo.
O relatório por período usa as leituras gravadas, então só há histórico a partir do
primeiro uso, e o programa precisa estar aberto para a atualização automática.
