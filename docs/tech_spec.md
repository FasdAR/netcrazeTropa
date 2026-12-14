# Описание
Это CLI приложение которое на netcraze/keenetic используя REST API обновляет данные по domain и ips

# Требование
Язык - GO
Тип приложения - CLI
Тесты - Покрыты пользовательские сценарии тестами, проходит Lint
Стек - Не использховать самописные решения, в приоритете использовать готовые решения котируемые сообществом, к примеру не писать собственную реализацию для CLI интерфейса, а использовать Cobra
Код должен быть понятен не только программисту, но и человеку который будет его читать и смотреть
Должен быть покрыт репозиторием

# Задача
Реализовать CLI для загрузки информации о сервисах - получить информацию об списках domain и ip и загрузить на netcraze/keenetic по REST API
Получать информацию об необходимых сервисах, типов данных, паролей и логинов на роутере приложение должно из конфига, ниже пример конфига:

```
# config.yaml
routers:
  - name: home
    update: true
    url: https://50412e02c5720685c13453a834.netcraze.io
    login: admin
    password: 1234
    vpn:
      interfaceId: Wireguard1        # уже существующее подключение на роутере
      services-path: "./services.yaml"

# services.yaml
services:
    chatgpt: [domain, cidr]
    claude: [domain, cidr]
    cursor: [domain, cidr]
    copilot: [domain]
    grok: [domain]
    stitch: [domain]
    discord: [domain, cidr]
    duolingo: [domain]
    flibusta: [domain]
    jetbrains: [domain]
    telegram: [domain, cidr]
    viber: [domain, cidr]
    whatsapp: [domain, cidr]
    signal: [domain]
    soundcloud: [domain]
    spotify: [domain]
    bbc: [domain]
    agents: [domain]
    bellingcat: [domain]
    meduza: [domain]
    pornhub: [domain]
    4pda: [domain]
    facebook: [domain]
    instagram: [domain]
    linkedin: [domain]
    snapchat: [domain]
    tiktok: [domain]
    x: [domain]
    aida64: [domain]
    anydesk: [domain, cidr]
    bestchange: [domain]
    medium: [domain]
    miro: [domain]
    notepad-plus-plus: [domain]
    notion: [domain]
    booktracker: [domain]
    kinozal: [domain]
    nnmclub: [domain]
    habr: [domain]
    rutor: [domain]
    rutracker: [domain]
    torrent: [domain]
    filmix: [domain]
    hdrezka: [domain]
    lostfilm: [domain]
    netflix: [domain, cidr]
    zeflix: [domain]
    youtube: [domain, cidr]
    revanced: [domain]
```

В примере приведено два конфига:
1. config.yaml хранит список роутеров, конфигурацию для доступа к роутерам, интерфейс VPN для которого будет установлен список сервисов
2. services.yaml это список сервисов и тип получаемых данных для этого сервиса

В сумме workflow cli я вижу такой:
- Пользователь выполянет команду init передав путь до конфига, далее программа зная этот конфиг выполняет другие команды CLI
- В рамках выполнения init программа проверяет доступ до роутера по переданным параметрам и выводит название роутера, и его версию ndms, в ином случае выдает ошибку
- Если получилось подключиться к роутеру, пользователь может выполнить команду updateRepo, тем самым выполнить обновления данных репозиториев откуда получает данные сервисов
- Если данные лежат на месте и пользователь вызывает команду updateService, то на основе репозитория и конфига services.yaml который был передан в config.yaml CLI вычислает нужыне службы и их тип данных, далее поочередно где сначала дообавляет domain адреса, а далее cidr адреса на роутер
- Если пользователь ввел info - то выводить информацию о роутере, и список interfaceId

# Правила работы
- Каждый этап CLI что требует ожидаения должен информироваться уведомлением об этом этапе, те выводить строку по типу Loading repo info
- При работе с cidr данными на роутере, сначало необходимо удалить все записи что уже были на роутере, потом добавить свои новые
- При работе с domain необходимо список доменов обобщить под группу службы как она именовалась в services, обязательно учитываем что у списка доменов есть свои ограничения по длине списка, если список уже выходит за рамки то сделать n списков с одинаковым именем и префиксом n по типу tropa_youtube_n, перед загрузкой списка необходимо удалить все старые спсики что есть на роутере при условии что имя списка начинается с tropa_youtube

# Источники
- Для работы с сервисами использовать библиотеку - https://github.com/FasdAR/cedra
- Для работы с netcraze использовать REST API - https://support.netcraze.ru/4g/nc-1213/ru/55035-using-api-methods-through-the-http-proxy-service.html
Пример работы с REST API на GO можно посомтреть в этом репозитории - https://github.com/noksa/gokeenapi
- Также ранее я уже пробовал реализовывать подобный проект который работает, но получился излишком сложный и непонятный, примеры его работы можно посмотреть здесь - /Users/fasd/Projects/Dev/netcrazeTropa