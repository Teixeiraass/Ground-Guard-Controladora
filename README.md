# Ground Guard Controller

Firmware da controladora ESP32. A controladora usa o MAC sem `:` como
`device_uid` e publica no mesmo contrato MQTT usado pelo backend:

- `ground-guard/devices/{device_uid}/state`
- `ground-guard/devices/{device_uid}/telemetry`
- `ground-guard/devices/{device_uid}/events`
- recebe comandos em `ground-guard/devices/{device_uid}/commands`

## Pareamento (BLE cifrado, GG-BLE-1)

Sem credenciais Wi-Fi salvas, a controladora anuncia o dispositivo BLE
`ground_guard_{device_uid}` (para o MAC `AA:BB:CC:DD:EE:FF`,
`ground_guard_AABBCCDDEEFF`) e expõe a característica
`7b5e0002-4b37-4f0d-9c2e-8f6f7c0d1001`.

Nada secreto trafega em claro. O app e a controladora montam uma sessão
cifrada (X25519 + AES-256-GCM) cuja chave depende do **código de pareamento**
da controladora, que só existe na etiqueta dela:

- quem está por perto não lê a senha do Wi-Fi nem os segredos devolvidos;
- um aparelho falso não conhece o código e não passa na verificação do app;
- quem não tem a etiqueta não consegue configurar a controladora.

O protocolo completo (mensagens, derivação de chaves e vetores de teste)
está em [docs/GG-BLE-1.md](docs/GG-BLE-1.md), junto dos vetores
(`docs/GG-BLE-1.vectors.json`) usados nos testes do app e do
firmware. Resumo do que o app vê:

1. Lê a característica: `{"status":"ready","device_uid":"…","firmware_version":"…","firmware_build":"…","sec":1}`.
   `"sec":1` indica firmware com GG-BLE-1.
2. Envia `hello` e recebe o `hello` da controladora com a prova de que ela
   conhece o código de pareamento.
3. Envia as credenciais Wi-Fi cifradas (`{"ssid":"…","password":"…"}`).
4. Recebe, cifrados: `connecting`, e depois `saved` (com `mqtt_password` e
   `claim_token`) ou `error` com o motivo (`wifi_failed`, `api_unreachable`,
   `invalid_wifi_credentials`, …).

Cada mensagem é uma linha de JSON terminada em `\n`, dividida em pedaços de
até 150 bytes. Após 5 tentativas inválidas a controladora responde `locked`
até a janela de pareamento fechar.

A rede nova só é gravada depois que a controladora conecta nela **e** alcança
a API; se falhar, a rede anterior é restaurada. As credenciais ficam em NVS e
não voltam a ser pedidas. O vínculo ao usuário é feito pela API autenticada
no app, depois do `saved`.

### Etiqueta de pareamento

O código é gerado uma vez pela própria controladora e só é impresso quando
pedido pela porta serial (acesso ao USB é posse física):

```sh
~/.platformio/penv/bin/python scripts/pairing_label.py /dev/cu.usbserial-XXXX
```

O script mostra `GG1:<UID>:<código>` e, se houver biblioteca de QR code
instalada, grava a imagem para imprimir e colar na controladora. Quem tem a
etiqueta consegue parear: não guarde cópias.

O comando serial `pairing-selftest` confere, na própria placa, a
criptografia do pareamento contra os vetores de referência (`PASS`/`FAIL`).
No computador, `test/host/run.sh` faz o mesmo com a lógica do protocolo.

### Quando o BLE abre

Toda vez que o Wi-Fi conecta, a controladora se auto-cadastra (sem dono) via
`POST /api/v1/controller-devices/register` em [`API_BASE_URL`](include/config.h),
enviando o hash do seu token de posse. O vínculo ao usuário continua exigindo
o pareamento BLE e a API autenticada.

O BLE **não** abre a cada conexão. Ele abre só:

- sem Wi-Fi configurado (fica aberto até configurar);
- pelo comando MQTT `PAIRING_START`, enviado pelo dono;
- após 3 recusas de senha pelo broker;
- se o Wi-Fi salvo ficar 10 minutos inacessível.

Nesses três últimos casos a janela dura `PAIRING_WINDOW_MS` (2 minutos, em
[include/config.h](include/config.h)).

## API por HTTPS

Com `API_BASE_URL` começando em `https://`, o auto-cadastro e a atualização de
firmware usam TLS, com o certificado conferido contra as raízes em
[include/api_root_ca.h](include/api_root_ca.h) e o nome do host. Em
desenvolvimento a API local não tem TLS e o endereço é `http://` (a
integridade da atualização vem do manifesto assinado).

O build de produção só compila com endereço `https://`:

```sh
GG_API_BASE_URL=https://api.exemplo.com pio run -e production
```

Para proteger a placa contra extração física dos segredos (secure boot e
criptografia do flash), veja [docs/PRODUCTION_HARDENING.md](docs/PRODUCTION_HARDENING.md).

## Comandos MQTT

```json
{
  "command_id": "uuid-do-comando",
  "action": "PAIRING_START"
}
```

O estado retido publica somente `status`, `is_online` e `is_irrigating`.
Ele é enviado ao conectar, a cada 30 segundos e no desligamento controlado.
O broker também recebe um LWT `OFFLINE` quando a conexão cai. A cada 30
segundos a controladora publica telemetria com `status`, `ip_address`,
`wifi_ssid` e `provisioning_required`. Os parâmetros do broker estão em
[include/config.h](include/config.h).

Os comandos `PAIRING_START`, `STATUS` e `CONFIGURE_CONTROLLER` são recebidos
em `/commands` e respondidos em `/events`. A configuração da controladora
(`controller_uuid` e `timezone`) fica persistida em NVS; um `command_id`
repetido recebe `SUCCESS` sem executar a configuração novamente.

## LED de status

O firmware usa o LED azul onboard da LilyGO T-Call SIM800 V1.3, controlado
pelo GPIO13. O LED vermelho onboard é o indicador de rede do SIM800L e é
controlado pelo próprio modem; ele não pode ser definido pelo firmware do
ESP32 como verde, amarelo ou vermelho.

Estados indicados pelo LED azul:

- Piscando: iniciando, aguardando provisionamento, conectando ou em falha
- Fixo: Wi-Fi e MQTT conectados

## Feedback de irrigação

O LED verde conectado ao GPIO21 indica o estado da irrigação:

- Aceso: recebeu e aplicou o comando `START`
- Apagado: recebeu e aplicou o comando `STOP`

O estado é persistido em NVS e restaurado após reinicialização. O estado MQTT
também publica `is_irrigating` com o valor atual.

Os detalhes técnicos continuam disponíveis pela Serial em 115200 baud. Cada
publicação MQTT informa no log o tópico, o payload, se foi retida e o
resultado (`OK` ou `ERRO`). Senhas não são incluídas nesses logs.

## Configuração local

`include/config.h` e `include/mqtt_ca.h` não vão para o git, porque mudam de instalação para instalação:

```sh
cp include/config.h.example include/config.h   # ajuste DEV_MACHINE_IP
# include/mqtt_ca.h é gerado pelo backend: make mqtt-certs
```

## Robustez

- **Watchdog:** se o laço principal passar 60 s sem dar sinal de vida, o chip reinicia sozinho (`lib/watchdog`). Esse reinício conta como falha para o OTA, então um firmware novo que trava é desfeito automaticamente.
- **Plataforma fixada** no `platformio.ini`, para a compilação ser reproduzível.
- **Teste do protocolo de pareamento** no computador: `sh test/host/run.sh`. Na placa: comando serial `pairing-selftest`.

## Produção

Secure boot e criptografia do flash **não estão ativados**. O que isso expõe, o que cada um protege e o passo a passo para um lote de produção estão em [`docs/PRODUCTION_HARDENING.md`](docs/PRODUCTION_HARDENING.md). São operações irreversíveis: leia antes de mexer em qualquer placa.

