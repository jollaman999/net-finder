# Net Finder

![Net Finder: 스캔이 호스트 목록을 제조사·호스트명·서비스로 채우고, IP 충돌과 ARP 위조 탭이 겹친 주소와 게이트웨이를 사칭하는 노트북을 잡아내고, DHCP·HSRP/VRRP·LLDP/CDP 탭이 인프라를 보여 주고, IPv6 보기로 바꿨다 돌아오고, 새 카메라가 붙은 뒤 JSON 내보내기와 비교하고, 설정에서 재시작을 기다리는 값과 실시간 로그와 HTTPS 인증서를 보고, 사용자 탭에서 관리자가 운영자를 추가하고, 백업 탭에서 설정을 비밀번호로 봉인한 파일로 내보내고, 업데이트 탭에서 실행 중인 버전과 최신 릴리스를 보고, 다크 모드로 끝나는 장면](demo.gif)

로컬 네트워크의 호스트를 IPv4와 IPv6로 실시간 탐색하고 모니터링하는 웹 대시보드입니다. 네트워크 인프라 탐지와 보안 위협 감시까지 단일 정적 바이너리로 수행합니다.

## 기능

- **IPv4 & IPv6 듀얼 스택 지원** - `-mode` 플래그로 IPv4 전용, IPv6 전용, 또는 동시 스캔 가능
- **ARP 기반 호스트 탐색** - 직접 연결된 서브넷을 ARP 요청으로 스캔하고, 수동 ARP 트래픽 캡처로 활성 IPv4 호스트를 발견합니다. 게이트웨이(라우팅 표의 모든 next hop)에는 직접 ARP 를 보내지 않고 커널 이웃 표에서 주소를 읽습니다. 그래서 게이트웨이를 ARP 스푸핑으로부터 지키는 호스트(arp_project)가 게이트웨이의 추가 포트를 계속 받아들입니다. Net Finder 가 도는 장비 자신도 자기 프로브에는 답하지 않지만 목록에 넣습니다
- **NDP 기반 호스트 탐색** - Neighbor Discovery Protocol 멀티캐스트 요청으로 IPv6 호스트를 발견합니다
- **다른 대역 탐색** - 인터페이스 자신의 대역 밖에 있는 서브넷 중, 같은 브로드캐스트 도메인의 L2 도달 가능한 secondary 대역은 대역별 합성 신원(실제 벤더 OUI를 가진 MAC + RFC 5227 프로브로 찾은 빈 소스 IP)으로 실제 MAC까지 수집합니다. 진짜 라우팅된 대역은 소스 위조 없이 실제 소스 IP에서 일반 L3 트래픽(TCP 연결 + ICMP echo)으로 탐색합니다. 라우팅 표가 게이트웨이로 보내는 대역은 ARP 가 라우터를 넘지 못하므로 MAC 수집을 건너뛰고, 스캔을 시작할 때부터 ARP 스캔과 나란히 주소마다 탐색 포트를 한꺼번에 두드려 찾습니다. 그 호스트는 라우팅된 대역을 다 훑을 때까지 기다리지 않고 응답하는 대로 2초마다 목록에 넣습니다. `-s` 를 주지 않으면 인터페이스 자신의 대역, 링크의 ARP 에 주소가 보인 대역(시작할 때와 그 뒤), 라우팅 표가 이 인터페이스의 게이트웨이로 보내는 망을 스캔합니다. 기본 경로, 호스트 경로(/31, /32), /16 보다 넓은 망은 뺍니다. 시작한 뒤 ARP 에 보인 대역은 사설 대역(10/8, 172.16/12, 192.168/16)의 송신자에게서만 배우고, 5초마다 4개, 모두 64개까지 배웁니다. NDP 에 보인 IPv6 프리픽스도 같은 수까지 배웁니다(전역 주소면 대역을 가리지 않음). 새 호스트는 5초마다 256개까지 목록에 넣습니다. 그래서 위조한 ARP·NDP 로 끝없이 스캔하게 만들 수 없습니다. `-s` 를 주면 그 서브넷만 스캔합니다
- **IP 충돌 감지** - 같은 IP를 사용하는 여러 MAC 주소를 식별하고(IPv4/IPv6 모두) 분류합니다: 실제 충돌은 표시하고, 체계적인 VIP / NIC 본딩 / SDN 패턴(여러 IP에 걸친 동일 MAC - 자기 주소로도 응답하는 장비의 두 번째 NIC 도 포함, 반복되는 벤더 쌍, OpenStack 오버레이, 전부 로컬 관리 MAC)은 *VIP/본딩 추정*으로 라벨링하여 알림에서 제외합니다
- **DHCP/DHCPv6 서버 탐지** - 네트워크의 DHCP 및 DHCPv6 서버를 발견하고 제공 IP, 서브넷 마스크, 라우터, DNS 서버 정보를 표시합니다
- **호스트명 해석** - DNS PTR, NetBIOS, mDNS, SMB(445)·RDP(3389)의 NTLM 응답(Windows·Samba 가 계정을 묻기 전에 알려 주는 컴퓨터 이름으로, NetBIOS 가 막힌 라우터 너머에도 닿습니다), TLS 인증서(443 포트, 그리고 이것들로 이름을 못 찾은 호스트는 서비스 탐지가 찾은 모든 TLS 포트), SMTP 배너, 수동 LLDP/CDP 교차 참조를 통해 호스트명을 해석합니다. 서버가 자기 인증서가 없을 때 만들어 내는 인증서의 이름(Traefik 의 무작위 `*.traefik.default`, ingress-nginx 의 `ingress.local`)은 쓰지 않습니다. IPv6 전용 모드에서는 내부 ARP를 사용하여 MAC 주소 매칭으로 호스트명을 공유합니다
- **서비스 탐지** - 초기 스캔 후 백그라운드에서 게이트웨이와 Net Finder 가 도는 장비 자신을 뺀 모든 호스트의 TCP 포트 65535개를 IPv4·IPv6 모두 SYN 스캔합니다. raw 소켓으로 보내고 응답은 AF_PACKET 에서 읽어 포트마다 연결 타임아웃을 기다리지 않습니다. 열린 포트는 먼저 듣기만 합니다: 연결하자마자 인사하는 서버(SSH, FTP, SMTP, POP3, IMAP, VNC, MySQL)는 그 인사로 알아보고 아무것도 보내지 않습니다. 말이 없는 포트에는 포트 번호가 가리키는 프로토콜로 먼저 묻습니다(3389 는 RDP, 445 는 SMB, 139 는 NetBIOS 세션 서비스). 그래서 이 서버들은 오류로 기록할 엉뚱한 TLS·HTTP 요청을 받지 않습니다. 그 프로토콜이 답하지 않으면 다른 서비스가 그 번호를 쓰는 것이니 아래 탐지를 이어 갑니다. 열린 포트는 HTTP/HTTPS(HTML title, `X-*-Version`/`Server` 헤더, JSON API 응답으로 식별, 리다이렉트 최대 3홉 추적) 및 주요 데이터베이스(MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Memcached, MSSQL, Oracle)를 프로빙합니다. 초기 스캔 뒤에 나타난 호스트(수동 ARP/NDP, 새로 보인 서브넷의 스윕)도 나타나고 몇 초 뒤 같은 방식으로 스캔하고, 주소가 다른 장비로 넘어간 경우도 다시 스캔합니다. 열린 포트가 256개를 넘는 호스트(모든 포트에 응답하는 SYN 프록시 등)는 잘 알려진 포트만 프로빙합니다. 결과는 실시간 진행 상태와 함께 점진적으로 표시됩니다
- **스캔 제외 목록** - 탐색을 보내지 않을 주소, IPv4·IPv6 대역, MAC, 제조사 접두를 설정에서 정하고 바로 적용합니다. 그 호스트도 표시와 함께 목록에는 나옵니다([스캔 제외 목록](#스캔-제외-목록) 참고)
- **OUI 벤더 조회** - IEEE OUI 데이터베이스를 사용하여 MAC 주소를 하드웨어 벤더에 매핑합니다
- **네트워크 프로토콜 리스너**
  - **HSRP** (Hot Standby Router Protocol) - Cisco HSRP v1/v2 광고 감지
  - **VRRP** (Virtual Router Redundancy Protocol) - VRRP 광고 캡처
  - **LLDP** (Link Layer Discovery Protocol) - 인접 스위치 및 네트워크 장비 탐색
  - **CDP** (Cisco Discovery Protocol) - Cisco 장비 및 상세 정보 탐색
- **보안 모니터링**
  - **ARP 스푸핑 탐지** - 호스트마다 목록에 있는 MAC 과 ARP 트래픽을 지속 비교하며, 게이트웨이 스푸핑 시 긴급 알림 발생. 주소가 다른 장비로 옮겨 가면(새 DHCP 임대, 노트북이 무선에서 유선으로) 한 번 알리고 충돌로 올립니다. 다시 확인할 때 새 MAC 만 응답하면 충돌을 해소하고 호스트를 새 MAC 으로 바꿉니다. 게이트웨이는 MAC 을 바꾸지 않아 사칭이 이어지는 동안 계속 알립니다
  - **NDP 스푸핑 탐지** - IPv6 NDP 트래픽을 감시하여 의심스러운 Neighbor Advertisement를 감지. 주소가 다른 장비로 옮겨 가면 한 번 알리고, 다시 확인할 때 새 MAC 만 응답하면 경보를 내리고 호스트를 새 MAC 으로 바꿉니다. 게이트웨이는 MAC 을 바꾸지 않아 사칭이 이어지는 동안 계속 알립니다
  - **DNS 스푸핑 탐지** - 여러 DNS 서버의 응답을 비교하여 불일치 및 비정상적으로 빠른 응답을 감지
- **이메일 알림** - 서브넷별 이메일 알림 설정 (IPv4/IPv6 이벤트 별도 선택), 암호화된 설정 저장 (AES-256-GCM)
- **웹 대시보드** - 실시간 스캔 진행률, 호스트 목록, 충돌 알림, 프로토콜 정보를 표시하는 싱글 페이지 웹 UI, 다국어 지원 (한국어, 영어, 일본어, 중국어)
- **설정 화면** - 상단 메뉴의 설정으로 엽니다. 일반(아래 명령줄 옵션과 같은 값), 로그, 알림(이메일), HTTPS, 계정(내 계정), 사용자, 백업(설정 내보내기와 가져오기), 업데이트, 서비스(그 자리에서 재시작) 탭이 있고, 재시작해야 반영되는 저장값은 탭 위에 따로 보여 줍니다. 역할마다 쓸 수 있는 탭만 보입니다
- **HTTPS** - 웹 UI 는 기본으로 HTTPS 로 제공되고, 처음 시작할 때 자체 서명 인증서를 만듭니다. 같은 포트의 `http://` 는 https 로 넘어갑니다. 인증서는 설정 화면에서 재시작 없이 재발급하거나 내 인증서로 교체할 수 있습니다
- **로그인** - 웹 UI 와 API 는 로그인해야 씁니다. 사용자를 여럿 두고 각각 관리자, 운영자, 조회자 역할을 줍니다([사용자와 역할](#사용자와-역할) 참고). 처음 시작할 때 root 만 읽을 수 있는 파일에 무작위 초기 비밀번호를 쓰며, 그 비밀번호로 처음 로그인하면 첫 관리자를 정합니다. 세션은 HttpOnly 쿠키와 CSRF 토큰을 쓰고, 로그인 실패는 횟수를 제한합니다
- **데이터베이스 하나** - 사용자, 설정, 이메일 알림 규칙, HTTPS 인증서를 SQLite 파일 하나에 두고, 그 안의 비밀 값은 따로 둔 키 파일로 암호화합니다([저장 데이터](#저장-데이터) 참고). 설정과 알림 규칙은 비밀번호를 건 파일로 내보내 다른 장비에서 가져올 수 있습니다
- **업데이트** - 업데이트 탭이 주기마다 GitHub 에서 새 릴리즈를 확인하고 변경 사항을 보여 줍니다. Net Finder 가 `-install` 로 등록한 systemd 서비스로 돌면 서명된 릴리즈를 설치하고 서비스를 재시작합니다([업데이트](#업데이트) 참고)
- **내보내기와 비교** - 상단 메뉴의 내보내기/비교는 전용 페이지를 엽니다 (대시보드와 설정 화면 어디서든). JSON 내보내기는 모든 목록(호스트, 충돌, DHCP, HSRP/VRRP, LLDP/CDP, 보안 알림)을 파일 하나로 저장합니다. CSV 는 열린 탭과 상관없이 목록 하나를 골라 저장하고, 호스트와 IP 충돌은 대시보드의 IPv4/IPv6 보기, 서브넷 선택, 검색어를 따릅니다. 예전에 내보낸 JSON 을 비교 상자에 끌어다 놓거나 눌러서 고르면 그 뒤 달라진 것을 페이지에 보여 줍니다: 새로 생긴 호스트, 사라진 호스트, 같은 IP 의 MAC 변경, 호스트명·제조사·서비스 변경, IP 충돌 발생·해소. 서버에는 아무것도 저장하지 않습니다

## 요구 사항

- Linux
- Go 1.27 이상
- root 권한 (원시 패킷 캡처에 필요)

외부 C 라이브러리가 필요 없습니다. Linux AF_PACKET raw socket을 직접 사용하여 런타임 의존성 없는 완전 정적 바이너리를 생성합니다.

## 빌드

```bash
make build
```

Makefile에 `CGO_ENABLED=0`이 기본 설정되어 있어, 완전 정적 바이너리가 생성됩니다.

기타 타겟:

```bash
make clean       # 바이너리와 릴리즈 파일 삭제
make deps        # Go 모듈 다운로드 및 정리
make update      # Go 모듈을 최신 버전으로 업그레이드
make fmt         # 소스 코드 포맷팅
make vet         # go vet 실행
```

## 설치

```bash
make install    # /usr/local/bin에 설치
make uninstall  # /usr/local/bin에서 제거
```

### systemd 서비스로 실행

```bash
sudo ./net-finder -install [플래그]
```

`-install` 은 실행 파일을 `/usr/local/bin/net-finder`(`-bin` 으로 다른 절대 경로)에 놓고, systemd 유닛 `/lib/systemd/system/net-finder.service` 를 써서 등록하고 시작합니다. GitHub 의 최신 릴리즈가 서명과 체크섬 확인을 통과하면 그것을, 아니면 지금 실행한 파일을 놓습니다. `-install` 옆에 준 다른 플래그는 유닛에 들어갑니다. 예: `sudo ./net-finder -install -i eth0`. 서비스는 root 로 `HOME=/root` 를 받아 돌므로 데이터베이스는 `/root/.config/net-finder` 에 둡니다. `-install` 을 다시 실행하면 실행 파일과 유닛을 바꾸고 서비스를 재시작합니다. 다른 실행 파일 자리에 등록된 서비스를 남겨 두게 되는 설치는 거부합니다. [업데이트](#업데이트) 탭에서 업데이트를 설치할 수 있는 것은 이 서비스뿐입니다.

## Docker

```bash
make docker-build   # Docker 이미지 빌드 (alpine 기반)
make docker-push    # 빌드 후 Docker Hub에 푸시
make docker-run     # 컨테이너 실행 (--network host, NET_RAW/NET_ADMIN, ./config 마운트)
make docker-up      # docker compose로 시작 (백그라운드)
make docker-down    # docker compose 중지
```

Docker로 직접 실행:

```bash
docker build -t net-finder .
docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/config:/root/.config/net-finder" -v /etc/machine-id:/etc/machine-id:ro \
  net-finder
```

원시 패킷 캡처를 위해 `--network host`가 필요합니다. `./config` 마운트에 데이터베이스와 그 키 파일이 남아 다음 실행에도 이어지고([저장 데이터](#저장-데이터) 참고), 초기 비밀번호도 여기에 `./config/initial-password` 로 생깁니다. `/etc/machine-id` 는 4.x 에서 올린 뒤 처음 시작할 때만 필요합니다. 4.x 가 이것으로 암호화해 둔 알림 규칙과 HTTPS 키를 옮기는 데 씁니다([4.x 에서 올리기](#4x-에서-올리기) 참고). 이미지 이름 뒤에 플래그를 전달할 수 있습니다:

```bash
docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/config:/root/.config/net-finder" -v /etc/machine-id:/etc/machine-id:ro \
  net-finder -i eth0 -p 8080
```

## 사용법

```bash
sudo ./net-finder [옵션]
```

### 옵션

| 플래그 | 기본값 | 설명 |
|--------|--------|------|
| `-i` | (자동 감지) | 사용할 네트워크 인터페이스 |
| `-s` | (자동 탐색) | 스캔할 서브넷 (콤마 구분 CIDR, 예: `192.168.1.0/24,10.0.0.0/24`) |
| `-p` | `9090` | 웹 대시보드 포트 (1-65535) |
| `-auto` | `true` | 실행 시 자동 스캔 시작 |
| `-mode` | `both` | IP 버전 모드: `ipv4`, `ipv6`, `both` |
| `-arp-rate` | `10` | 초당 최대 ARP 패킷 수 (Dynamic ARP Inspection 임계치 회피를 위해 낮게 유지), 1-1000 |
| `-probe-rate` | `100` | 초당 최대 라우팅 L3 liveness 프로브 수, 1-10000 |
| `-syn-rate` | `20000` | 백그라운드 서비스 스캔의 SYN 스캔 전송 속도 (초당 패킷 수), 1-100000 |
| `-portscan-rate` | `500` | 지연 기반 적응형 포트 스캔 속도의 상한 (초당 연결 수). 스캔하는 주소 계열의 주소가 인터페이스에 없을 때 씀, 1-10000 |
| `-https` | `true` | 웹 UI 를 HTTPS 로 제공. `-https=false` 면 평문 HTTP 로 제공 |
| `-reset-password` | | 관리자를 정할 새 초기 비밀번호 파일을 만든 뒤 종료 (다른 사용자는 그대로 둠) |
| `-install` | | Net Finder 를 systemd 서비스로 설치하고 시작. 함께 준 다른 플래그는 유닛에 들어감 ([systemd 서비스로 실행](#systemd-서비스로-실행) 참고) |
| `-bin` | `/usr/local/bin/net-finder` | `-install` 과 함께, 실행 파일을 놓을 자리 |

같은 값(`-reset-password`, `-install`, `-bin` 제외)은 웹 UI 설정에서도 바꿀 수 있고(`-https` 는 HTTPS 탭), 데이터베이스에 저장됩니다([저장 데이터](#저장-데이터) 참고). 명령줄에 준 플래그가 저장된 값보다 우선하며, 설정 화면에는 그 값이 잠금으로 표시됩니다. 설정 화면에서 저장한 값은 다음 재시작 때 반영되고, 재시작은 설정 화면에서 그 자리에서 할 수 있습니다.

### 예시

```bash
# 인터페이스와 서브넷 자동 감지, 포트 9090에서 대시보드 실행
sudo ./net-finder

# 인터페이스와 서브넷 지정
sudo ./net-finder -i eth0 -s 192.168.1.0/24

# 여러 서브넷을 커스텀 포트로 스캔
sudo ./net-finder -s 192.168.1.0/24,10.0.0.0/24 -p 8080

# IPv6 전용 스캔
sudo ./net-finder -mode ipv6

# IPv4 전용 스캔
sudo ./net-finder -mode ipv4

# 자동 스캔 없이 시작 (웹 UI에서 수동 트리거)
sudo ./net-finder -auto=false

# 웹 UI 를 평문 HTTP 로 제공
sudo ./net-finder -https=false
```

웹 대시보드는 `https://localhost:9090` (또는 지정한 포트)에서 자동으로 열립니다. 처음 접속할 때 자체 서명 인증서라 브라우저가 경고합니다. [HTTPS](#https) 를 보세요.

### 첫 로그인

1. 처음 시작하면 Net Finder 가 무작위 비밀번호를 `~/.config/net-finder/initial-password` 에 씁니다 (권한 0600, root 로 실행하면 `/root/.config/net-finder/`). `docker compose` 로 실행하면 `./config/initial-password` 에 생깁니다. 로그에는 파일 위치만 나오고 비밀번호는 나오지 않습니다.
2. 대시보드(`https://<호스트>:9090`, `http://` 로 열어도 그리로 넘어감)를 열고 자체 서명 인증서에 대한 브라우저 경고를 넘긴 뒤([HTTPS](#https) 참고), 아이디는 비워 둔 채 그 비밀번호로 로그인합니다.
3. 첫 관리자의 아이디와 비밀번호(8자 이상, 72바이트 이하)를 정합니다. 초기 비밀번호는 더 이상 쓸 수 없고 파일은 지워집니다.

내 아이디·비밀번호는 설정 화면의 계정 탭에서 바꿉니다. 비밀번호를 잊었으면 관리자가 사용자 탭에서 새 비밀번호를 정해 줄 수 있습니다. 로그인할 수 있는 관리자가 없으면 Net Finder 를 멈추고 `sudo ./net-finder -reset-password` (docker 는 `docker compose run --rm net-finder -reset-password`) 를 실행한 뒤 다시 시작합니다. 사용자는 그대로 남고, 1번처럼 새 초기 비밀번호가 생깁니다. 아이디는 비워 둔 채 그 비밀번호로 로그인해 관리자의 아이디와 비밀번호를 정합니다. 새 아이디면 관리자가 하나 늘고, 이미 있는 아이디면 그 사용자가 새 비밀번호와 관리자 역할을 받습니다.

세션은 12시간 쓰지 않거나 7일이 지나면 끝나고, Net Finder 를 다시 시작하면 모든 세션이 끝납니다. 한 주소에서 5번 틀리면 1분 동안 막고, 그 뒤 틀릴 때마다 두 배씩 늘려 최대 15분까지 막습니다. 모든 주소를 합쳐 15분에 20번을 넘게 틀리면 그 뒤 로그인 시도마다 1초씩 늦춥니다. 맞는 비밀번호는 그래도 들어갑니다.

### 사용자와 역할

사용자는 100명까지 두고, 각각 역할 하나를 줍니다:

| 역할 | 할 수 있는 것 |
|------|---------------|
| 관리자 | 전부. 설정, 로그, HTTPS, 재시작, 사용자, [설정 내보내기와 가져오기](#설정-내보내기와-가져오기), [업데이트](#업데이트)도 관리자만 합니다 |
| 운영자 | 조회자가 하는 것에 더해 스캔 시작·중지, 스캔하는 IP 모드 전환, 이메일 알림 규칙 관리 |
| 조회자 | 스캔 결과 보기만. 대시보드의 IPv4/IPv6 보기 전환은 그 사용자의 브라우저 화면만 바꿉니다 |

- 모든 사용자는 설정 화면의 계정 탭에서 자기 아이디와 비밀번호를 바꿉니다.
- 관리자는 사용자 탭에서 사용자를 추가하고, 역할을 바꾸고, 새 비밀번호를 정하고, 지웁니다. 바꿀 때마다 관리자 자신의 현재 비밀번호를 묻고, 누가 바꿨는지 로그에 남깁니다.
- 마지막 관리자는 지우거나 다른 역할로 바꿀 수 없습니다.
- 사용자를 바꾸거나 지우면 그 사용자의 세션은 끝납니다.
- 비밀번호는 8자 이상, 72바이트 이하입니다 (bcrypt 가 그 뒤는 읽지 않음).
- 설정 화면은 역할마다 쓸 수 있는 탭만 보여 주고(조회자는 계정, 운영자는 알림도), 역할이 할 수 없는 요청에 서버는 403 으로 답합니다.

### 스캔 제외 목록

설정 화면 일반 탭(관리자)에 아무 탐색도 보내지 않을 대상을 한 줄에 하나씩 적습니다. `#` 뒤는 메모입니다.

```
192.0.2.10            # IPv4 주소
192.0.2.64/28         # IPv4 대역
2001:db8:1::/64       # IPv6 프리픽스
fd00::25              # IPv6 주소
aa:bb:cc:dd:ee:ff     # MAC
aa:bb:cc              # 제조사 접두 (MAC 앞 3바이트)
```

- 여기에 걸린 곳으로는 ARP 요청(스캔, 재확인, ICMP 보조 스캔, 하베스트), L3 탐색, SYN·연결 포트 스캔, 이름·서비스 조회(PTR, NetBIOS, mDNS, SMB, RDP, TLS, SMTP, HTTP, DB)를 보내지 않고, 걸린 DNS 서버에는 DNS 위조 확인 질의도 보내지 않습니다. 보낼 때마다 목록을 보므로 돌고 있는 스캔에도 바로 들어갑니다. 저장하면 재시작 없이 적용되고, 설정 내보내기에도 들어갑니다.
- 걸린 호스트는 제외하기 전에 찾은 그대로(주소, MAC, 이름) "스캔 제외" 표시와 함께 목록에 남고, 그 대역을 스캔하는 동안은 다음 스캔이나 새 스캔에서도 빠지지 않습니다. 전에 찾은 적이 없는 호스트는 스스로 보낸 ARP·NDP 로 알게 되면 목록에 나옵니다. 이름도 묻지 않으므로, 전에 찾은 이름이 없으면 이름 칸에 "스캔 제외 대상" 이 나옵니다. IP 충돌과 ARP/NDP 위조 감시는 그대로 합니다.
- MAC·제조사 규칙은 그 주소가 그 MAC 으로 한 번 응답한 뒤부터 걸리므로, 스캔마다 그 주소로 ARP 요청 1개는 먼저 나갑니다. 그것도 막으려면 주소도 함께 적습니다. 라우터 뒤 호스트는 MAC 을 모르니 MAC 규칙이 걸리지 않습니다. IPv6 NDP 탐색은 모든 노드에 보내는 멀티캐스트 한 번이라 특정 호스트만 뺄 수 없습니다.
- 규칙은 1024개까지이고, 어느 형식도 아닌 줄은 몇째 줄인지 알려 주고 저장을 거절합니다.

### 로그

로그는 지금처럼 stderr 로 나가고, 줄마다 수준이 붙습니다: `2026/12/06 11:52:16 [INFO] Mode: both`. 설정 화면의 로그 탭에서 메모리에 남긴 최근 2000줄을 보고(수준 거르기, 검색, 5초마다 새로 고침, 내려받기) 로그 설정을 바꿉니다. 설정은 다른 설정과 함께 데이터베이스에 저장됩니다:

| 설정 | 기본값 | 설명 |
|------|--------|------|
| 수준 | `info` | `debug`, `info`, `warn`, `error` 중 하나. 저장하면 바로 반영됩니다. 웹 요청 줄은 `debug` 라서 기본 수준에서는 나오지 않습니다. 대시보드가 주기적으로 부르는 `/api/status`, `/api/hosts`, `/api/logs` 는 남기지 않습니다 |
| 파일 저장 | 꺼짐 | 로그를 파일에도 씁니다. 이것과 아래 설정은 다음 재시작 때 반영됩니다 |
| 경로 | `~/.config/net-finder/logs/net-finder.log` | `docker compose` 는 `./config/logs/net-finder.log`. 시스템 폴더(/etc, /usr, /proc 등) 밖의 다른 절대 경로도 쓸 수 있습니다. 새 파일은 이름이 `.log` 로 끝나야 하고, 이미 있는 파일은 Net Finder 로그여야 합니다 |
| 최대 크기 | 100 MB | 파일이 이 크기를 넘게 되면 `net-finder-<시각>.log` 로 이름을 바꾸고 새 파일을 시작합니다 |
| 보관할 옛 파일 수 | 5 | 0 이면 모두 보관 |
| 옛 파일 보관 일수 | 30 | 0 이면 기간 제한 없음 |
| 압축 | 켬 | 이름을 바꾼 옛 파일을 gzip 으로 압축 |

로그 파일은 권한 0600, 폴더는 0700 으로 만듭니다.

### HTTPS

웹 UI 는 기본으로 HTTPS 로 제공되어 비밀번호와 세션 쿠키가 네트워크에 평문으로 다니지 않습니다.

- 처음 시작할 때 `localhost`, 호스트명, 장비의 주소로 자체 서명 인증서(ECDSA P-256, 825일)를 만들어 데이터베이스에 둡니다. 개인 키는 SMTP 비밀번호처럼 키 파일로 암호화해 저장합니다([저장 데이터](#저장-데이터) 참고). 로그에 SHA-256 지문이 찍힙니다.
- 키 파일 없이 데이터베이스나 그 백업만 복사되면 개인 키를 읽을 수 없습니다. 같은 장비의 root 는 키 파일도 읽을 수 있으므로 막지 못합니다. 키 파일을 잃거나 바꾸면 개인 키를 풀 수 없어서 시작할 때 새 자체 서명 인증서를 만들고, 설치했던 인증서는 다시 넣어야 합니다.
- 4.x 가 `tls/` 에 두던 인증서는 처음 시작할 때 데이터베이스로 옮깁니다([4.x 에서 올리기](#4x-에서-올리기) 참고).
- 자체 서명 인증서라 처음 접속할 때 브라우저가 경고합니다. 지문이 로그나 HTTPS 탭의 지문과 같은지 확인하고 넘어가세요. 이 인증서는 이름 제약(Name Constraints)으로 이 장비의 이름과 주소에만 쓰이게 묶여 있어서, 브라우저나 OS 에 신뢰시켜도 다른 사이트를 보증하지 못합니다.
- `http://` 주소도 그대로 열립니다. 같은 포트로 온 평문 HTTP 는 그 포트의 `https://` 로 307 리다이렉트합니다. 인증서에 들어 있는 호스트명·주소일 때만 보냅니다.
- 설정 화면의 HTTPS 탭에서 인증서(주체, 발급자, 이름, 유효 기간, 남은 날)를 보고, 새 자체 서명 인증서를 만들거나, 내 인증서 체인과 개인 키(PEM, 서버 인증서를 먼저)로 교체합니다. 암호 걸린 키는 키 비밀번호와 함께 두 형식을 받습니다: PBES2(PBKDF2 와 AES-CBC)로 암호화한 PKCS#8 `ENCRYPTED PRIVATE KEY`(`openssl genpkey ... -aes256`, `openssl pkcs8 -topk8 -v2 aes-256-cbc` 가 쓰는 형식)와 옛 `Proc-Type: 4,ENCRYPTED` 형식(`openssl ec -aes256`, `openssl rsa -aes256`). 키 비밀번호는 키를 푸는 데만 쓰고 저장하거나 로그에 남기지 않으며, 푼 키는 위와 같이 데이터베이스에 저장합니다. 재발급과 교체는 재시작 없이 새 연결부터 바로 반영되고, 현재 비밀번호가 필요합니다. HTTPS 가 꺼져 있을 때 저장한 인증서는 HTTPS 를 켜면 씁니다.
- 저장된 인증서가 없거나, 읽을 수 없거나, 만료됐거나, 키와 짝이 맞지 않거나, 키를 풀 수 없으면 시작할 때 새 자체 서명 인증서를 만들고 이유를 로그에 남깁니다. 인증서를 준비하지 못하면 평문 HTTP 로 내려가지 않고 멈춥니다. 평문 HTTP 로 띄우려면 `-https=false` 로 시작합니다.
- `Strict-Transport-Security`(30일)는 CA 가 발급한 인증서일 때만 보내고, 자체 서명 인증서일 때는 보내지 않습니다.
- HTTPS 를 끄려면 HTTPS 탭에서 체크를 풀고 저장한 뒤(현재 비밀번호 필요) 재시작하거나, `-https=false` 로 시작합니다. 이때는 HTTPS 탭의 설정도 잠깁니다. 재시작 버튼은 바뀐 스킴으로 페이지를 다시 엽니다.

### 저장 데이터

사용자, 설정, 이메일 알림 규칙, HTTPS 인증서는 SQLite 데이터베이스 하나 `~/.config/net-finder/net-finder.db` (`docker compose` 는 `./config/net-finder.db`, 권한 0600)에 둡니다. 그 안의 비밀 값인 SMTP 비밀번호와 인증서 개인 키는 AES-256-GCM 으로 암호화하고, 그 키는 처음 시작할 때 무작위로 만들어 `~/.config/net-finder/keys/net-finder.key` (권한 0600, 폴더 0700)에 둡니다. 다른 사용자가 읽을 수 있는 키 파일은 거부하고, 0600 으로 바꿀 때까지 Net Finder 는 시작하지 않습니다.

- 데이터베이스만 복사해서는 SMTP 비밀번호와 개인 키를 알 수 없습니다. 백업할 때는 키 파일도 같이 둡니다.
- 키 파일을 잃으면 다음 시작 때 새 키 파일을 만듭니다. SMTP 비밀번호는 다시 넣어야 하고, 새 자체 서명 인증서를 만듭니다(설치했던 인증서는 다시 넣어야 함).
- `/etc/machine-id` 는 더 이상 암호화에 쓰지 않습니다. 4.x 가 그것으로 암호화해 둔 것을 옮길 때만 읽습니다.

### 4.x 에서 올리기

5.0.0 을 처음 시작할 때 4.x 가 설정 폴더에 두던 파일을 한 번 데이터베이스로 옮깁니다. 파일은 바꾸거나 지우지 않고 그대로 둡니다:

| 파일 | 데이터베이스에 들어가는 것 |
|------|----------------------------|
| `account.json` | 관리자 한 명. 비밀번호는 그대로 쓰고, 처음 로그인할 때 bcrypt 로 다시 해시합니다 |
| `settings.json` | 설정 |
| `alerts.dat` | 이메일 알림 규칙. `/etc/machine-id` 로 풀기 때문에 docker 에서는 처음 시작할 때 그 마운트를 남겨 둡니다. 풀리지 않으면 경고를 로그에 남기고, 규칙은 다시 넣어야 합니다 |
| `tls/cert.pem` 과 `tls/key.enc` 또는 `tls/key.pem` | HTTPS 인증서. `key.enc` 도 `/etc/machine-id` 로 풀고, 풀리지 않으면 새 자체 서명 인증서를 만듭니다 |

옮긴 뒤에는 이 파일들을 읽지 않으므로 직접 지워도 됩니다(`tls/key.pem` 이 있다면 개인 키가 암호화되지 않은 채 들어 있음). 4.x 로 되돌리면 옛 파일을 다시 읽고, 그 사이에 바꾼 것은 들어 있지 않습니다.

### 설정 내보내기와 가져오기

관리자는 설정 화면의 백업 탭에서 설정과 이메일 알림 규칙을 SMTP 비밀번호까지 함께, 직접 정한 비밀번호(8자 이상)로 암호화한 파일(`net-finder-settings-<날짜>-<시각>.nfsettings`)로 내보내고, 그 파일을 다른 장비에서 골라 넣거나 탭에 끌어 놓아 가져올 수 있습니다. 가져온 뒤 탭은 바뀐 설정과 건너뛴 설정을 보여 주고, 재시작이 필요한 설정이 바뀌었으면 재시작을 권합니다. 파일은 [tunnel-manager](https://github.com/jollaman999/tunnel-manager) 형식으로 scrypt(N=2^15, r=8, p=1)와 AES-256-GCM 으로 암호화하고, `nfpwenc:v1:` 로 시작합니다. 내보낼 때와 가져올 때 모두 계정 비밀번호를 다시 묻습니다.

- 가져오면 이메일 알림 규칙을 파일의 것으로 바꾸고 설정을 반영합니다. 단, 명령줄로 정한 설정과 이 장비에 없는 네트워크 인터페이스는 빼고, 뺀 것은 건너뛴 항목으로 알려 줍니다.
- 사용자와 HTTPS 인증서는 파일에 들어가지 않습니다.
- [API 엔드포인트](#api-엔드포인트)의 `/api/export/settings`, `/api/import/settings` 를 보세요.

### 업데이트

설정 화면의 업데이트 탭(관리자만)은 지금 도는 버전, GitHub 의 [jollaman999/net-finder](https://github.com/jollaman999/net-finder/releases) 최신 릴리즈, 마지막으로 확인한 시각, 그리고 릴리즈가 더 새 것인지, 최신인지, 비교할 수 없는지, 확인이 실패했는지를 보여 줍니다. 확인 실패는 실패로 말하고 "최신" 으로 말하지 않습니다. 비교하는 것은 숫자 세 개로 된 태그(`v5.0.1`, `5.0.1`)뿐이고, 그 밖의 태그는 비교할 수 없다고 보여 주며 설치하지 않습니다.

**확인.** 최신 릴리즈와 최근 릴리즈 30개의 목록을 GitHub API 에서 자격증명 없이 읽고, 30초 안에 끝나지 않으면 실패로 봅니다. 아무것도 내려받지 않습니다. 탭을 열 때가 아니라 주기마다 돌고, 지금 확인을 누르면 바로 돕니다. 설정은 이 탭에 있고, 데이터베이스에 저장되며 저장하는 즉시 반영됩니다:

| 설정 | 기본값 | 설명 |
|------|--------|------|
| 새 릴리즈 확인 | 켜짐 | 주기 확인을 켜고 끕니다 |
| 확인 주기(시간) | 24 | 1~8760 |
| 묻지 않고 새 릴리즈 설치 | 꺼짐 | 아래 참고 |

확인할 때마다(지금 확인이든 주기든, 실패했든 아니든) 그 시각과 결과를 설정 폴더의 `update-check.last` 에 남깁니다. 재시작한 뒤에도 탭은 그 결과를 다시 보여 주고(지금 도는 버전과 다시 비교), 주기는 그 시각부터 세므로, 재시작했다고 바로 확인하거나 주기를 처음부터 세지 않습니다. 파일이 없으면 첫 확인은 시작하고 한 주기 뒤입니다.

**변경 사항.** 버전 아래에 지금 버전 다음부터 최신까지 모든 릴리즈의 변경 사항을 최신부터, 가장 새 것은 펼친 채로 보여 줍니다. 지금 버전이 최신이면 지금 버전의 것을 보여 줍니다. 릴리즈에 쓰인 그대로 영어로 보이며, 마크다운은 그려서 보여 줍니다: 제목, 목록과 그 아래 하위 목록, 코드 블록, 표, 구분선, **굵게**, `코드`, 링크. 링크는 http 와 https 주소만 만들고, 노트 안의 것을 HTML 로 읽지는 않습니다. 릴리즈마다 GitHub 의 릴리즈 페이지 링크가 있습니다. 초안과 사전 릴리즈는 빼고, 릴리즈 하나의 변경 사항은 32 KiB 뒤를 자릅니다.

**Docker.** 컨테이너에서는 확인과 변경 사항까지만 되고 설치는 안 됩니다. 새 이미지를 받아 컨테이너를 다시 만들어 업데이트하세요.

**설치.** 설치 버튼은 마지막 확인이 새 릴리즈를 찾았고 이 프로세스가 `-install` 로 등록한 systemd 서비스의 메인 프로세스일 때만 나옵니다(root 로, 데이터를 `/root/.config/net-finder` 에 두고, 유닛이 띄우는 실행 파일로 돌 때. 직접 띄운 복사본은 해당하지 않음). 아니면 탭이 이유를 적습니다. 설치는 계정 비밀번호를 다시 묻습니다. 그러면 Net Finder 가 유닛이 주는 인자와 `-install` 로 자기를 별도의 임시 systemd 유닛으로 다시 띄우고, 그 프로세스가 이 장비용 릴리즈 바이너리(`net-finder-linux-amd64` 또는 `net-finder-linux-arm64`)를 내려받아, `SHA256SUMS` 의 ed25519 서명(`SHA256SUMS.sig`)을 Net Finder 에 들어 있는 릴리즈 키로 확인하고, `SHA256SUMS` 첫 줄 `# net-finder vX.Y.Z` 가 릴리즈 태그와 같은지 보고, 바이너리의 SHA-256 을 대조한 뒤, 서비스를 멈추고 바이너리를 놓고 서비스를 다시 시작합니다. 재시작으로 모든 세션이 끝나므로 페이지는 최대 3분 기다린 뒤 다시 로그인하라고 하고, 로그인하면 탭이 버전이 바뀌었는지 알려 줍니다. 업데이트는 릴리즈를 설치하거나 아무것도 설치하지 않습니다. 릴리즈를 쓸 수 없으면 아무것도 멈추거나 바꾸지 않습니다. 개발용 빌드(`-tags dev`)는 서명 확인을 건너뛰고, 탭의 버전 옆에 그렇다고 적습니다.

- 설치는 한 번에 하나만 돕니다. 설치는 설정 폴더의 `install.lock` 을 잡고, 잡혀 있는 동안에는 다시 누르기, 주기 설치, 터미널에서 친 `-install` 을 거부합니다.
- 탭에서 시작한 설치가 실패하면 그 이유를 설정 폴더의 `update-install.problem` 에 남기고, 탭은 다음 설치가 시작될 때까지 재시작한 뒤에도 그것을 보여 줍니다. 설치 자체의 보고는 시스템 저널에 있습니다.

**묻지 않고 설치.** 기본은 꺼짐입니다. 켜면 주기 확인이 찾은 새 릴리즈를 아무도 설치를 누르지 않아도, 릴리즈가 나온 때가 언제든 설치하고 서비스를 재시작합니다. 켤 때 계정 비밀번호를 묻습니다. 주기 확인이 방금 한 결과로만, 설치 버튼이 나올 조건에서만 동작합니다. 이것이 켜진 채 내보낸 [설정 파일](#설정-내보내기와-가져오기)은 가져오는 곳에서도 이것을 켭니다.

## 동작 방식

1. **OUI 데이터베이스 로드** - IEEE OUI 벤더 데이터베이스를 다운로드하고 캐싱합니다
2. **병렬 스캔** - `-mode`에 따라 모든 탐색 단계를 동시에 실행합니다:
   - 연결된 IPv4 서브넷 ARP 스캔, 다른 대역의 MAC 수집 / L3 프로브, 및/또는 IPv6 서브넷 NDP 스캔 후 호스트명 해석
   - DHCP/DHCPv6 서버 탐지 후 DNS 스푸핑 검사
   - HSRP, VRRP, LLDP, CDP 프로토콜 리스너 (30초 캡처 윈도우)
3. **백그라운드 모니터링** - 초기 스캔 완료 후 지속적으로 감시합니다:
   - 새로운 HSRP/VRRP/LLDP/CDP 광고
   - 스푸핑 가능성을 나타내는 ARP 트래픽 이상 (IPv4)
   - 스푸핑 가능성을 나타내는 NDP 트래픽 이상 (IPv6)
   - 새로 나타난 서브넷과 호스트를 자동으로 편입 (속도 제한)
4. **백그라운드 서비스 스캔** - 각 호스트의 TCP 포트 65535개를 SYN 스캔하고, 열린 포트에 HTTP/HTTPS 및 데이터베이스 서비스를 프로빙합니다. IPv4 호스트를 먼저 스캔한 후 IPv6를 진행합니다. 나중에 발견된 호스트는 나타나는 대로 더해집니다. 결과는 웹 UI에 점진적으로 업데이트됩니다. 인터페이스에 그 주소 체계의 주소가 없으면 그 주소 체계는 지연 기반 적응형 connect 스캔으로 대신합니다. 같은 포트를 훑지만 포트마다 응답을 기다려야 합니다

패킷 캡처는 Linux `AF_PACKET` raw socket과 커널 수준 BPF 필터를 사용하여 libpcap 없이 동작합니다. 패킷 파싱은 `gopacket/layers` (순수 Go)로 처리합니다.

## API 엔드포인트

`/api/login` 과 `/api/session` 말고는 모두 로그인한 세션(`nf_session` 쿠키)이 있어야 하고, 그 세션의 역할이 쓸 수 있는 엔드포인트여야 합니다([사용자와 역할](#사용자와-역할) 참고). 아니면 403 으로 답합니다. 초기 비밀번호로 연 세션은 `/api/setup` 과 `/api/logout` 만 씁니다. GET 이 아닌 요청은 `/api/login` 이 돌려준 CSRF 토큰을 `X-CSRF-Token` 헤더로도 보내야 합니다.

| 엔드포인트 | 메서드 | 설명 |
|------------|--------|------|
| `/api/login` | POST | `username`, `password` 로 로그인. 세션 쿠키를 설정하고 CSRF 토큰을 돌려줌 |
| `/api/session` | GET | 이 브라우저가 로그인했는지, 누구로 어떤 역할(`role`)인지, 첫 설정이 남았는지 |
| `/api/setup` | POST | `username`, `password` 로 관리자 설정 (설정용 세션에서만). 새 사용자를 만들거나, 이미 있는 아이디면 새 비밀번호와 관리자 역할을 줌 |
| `/api/account` | PUT | `{current, username, password}` 로 내 아이디·비밀번호 변경 |
| `/api/logout` | POST | 세션 종료 |
| `/api/status` | GET | 스캔 상태 및 진행률 |
| `/api/scan/start` | POST | 새 스캔 시작 |
| `/api/scan/stop` | POST | 현재 스캔 중지 |
| `/api/hosts` | GET | 발견된 호스트 목록 |
| `/api/conflicts` | GET | IP 주소 충돌 |
| `/api/dhcp` | GET | 탐지된 DHCP 서버 |
| `/api/dhcpv6` | GET | 탐지된 DHCPv6 서버 |
| `/api/hsrp` | GET | HSRP 광고 |
| `/api/vrrp` | GET | VRRP 광고 |
| `/api/lldp` | GET | LLDP 이웃 장비 |
| `/api/cdp` | GET | CDP 이웃 장비 |
| `/api/hostnames` | GET | 해석된 호스트명 |
| `/api/security/arp` | GET | ARP 스푸핑 알림 |
| `/api/security/ndp` | GET | NDP 스푸핑 알림 |
| `/api/security/dns` | GET | DNS 스푸핑 알림 |
| `/api/mode` | GET/PUT | 현재 IP 버전 모드. PUT `{mode}` 는 모드를 바꾸고 스캔을 다시 시작 |
| `/api/version` | GET | 지금 도는 버전: `{version}` |
| `/api/interfaces` | GET | 사용 가능한 네트워크 인터페이스 |
| `/api/settings` | GET/PUT | 저장된 설정, 지금 도는 값, 명령줄 플래그로 잠긴 칸, 재시작을 기다리는 저장값. PUT 은 보낸 칸만 바꾸고, `https.enabled` 를 끄거나 `update.autoInstall` 을 켤 때는 `currentPassword` 도 필요 (틀리면 403, `code: "bad_credentials"`) |
| `/api/restart` | GET/POST | POST 는 같은 실행 파일·인자·환경으로 그 자리에서 다시 시작해 저장한 설정을 반영 |
| `/api/logs` | GET | 메모리에 남긴 최근 로그 줄. `?lines=N`(기본 200, 최대 2000), 응답은 `{lines: [{time, level, message}], max, file: {enabled, path, size}}` |
| `/api/logs/download` | GET | 지금 쓰는 로그 파일을 `text/plain` 첨부로 내려줌. 파일 저장이 꺼져 있으면 메모리에 남긴 줄 |
| `/api/certificate` | GET | 지금 쓰는 HTTPS 인증서: `{fingerprintSha256, subject, issuer, selfSigned, hosts, notBefore, notAfter, daysRemaining, certPem, httpsEnabled, httpsRunning}`. 개인 키는 주지 않음 |
| `/api/certificate` | PUT | `{certPem, keyPem, keyPassphrase, currentPassword}` 로 인증서 교체. 응답은 `{certificate, previousFingerprintSha256, warning, httpsRunning}` |
| `/api/certificate/renew` | POST | `{currentPassword}` 로 새 자체 서명 인증서를 만듦. 응답은 `{certificate, previousFingerprintSha256, httpsRunning}` |
| `/api/alerts` | GET/POST/PUT/DELETE | 이메일 알림 설정 관리 |
| `/api/alerts/test` | POST | 테스트 알림 이메일 발송 |
| `/api/users` | GET | 사용자 목록: `[{username, role, self}]`. `self` 는 내 계정 표시 |
| `/api/users` | POST | `{current, username, password, role}` 로 사용자 추가 |
| `/api/users` | PUT | `{current, username, role, password}` 로 역할 변경, 새 비밀번호 설정, 또는 둘 다. 그대로 둘 것은 빼고 보냄 |
| `/api/users` | DELETE | `{current, username}` 로 사용자 삭제 |
| `/api/export/settings` | POST | `{password, accountPassword}` 로 설정과 이메일 알림 규칙을 내보냄. 응답은 `{kind, file, exportedAt, alerts}`, `file` 이 암호화된 내용 |
| `/api/import/settings` | POST | `{password, file, accountPassword}` 로 파일을 가져옴. 응답은 `{status, changes, skipped, alerts, restartRequired, exportedAt, exportedBy}` |
| `/api/update` | GET | 마지막 확인이 찾은 것: `{version, devBuild, latest, newer, comparable, checkedAt, problem, notes: [{tag, publishedAt, body, url}], installable, installProblem, installRunning}`. 첫 확인 전에는 `checkedAt` 이 null |
| `/api/update/check` | POST | 지금 확인. `GET /api/update` 와 같은 응답, 실패하면 502 와 `code: "check_failed"`, 이유 |
| `/api/update/install` | POST | `{accountPassword}` 로 새 릴리즈를 설치. 설치가 시작되면 `GET /api/update` 와 같은 응답 (설치는 서비스 재시작으로 끝남) |

`/api/users` 는 관리자만 쓰고, `current` 는 관리자 자신의 비밀번호입니다. 값이 잘못되면 400, 현재 비밀번호가 틀리면 403 과 `code: "bad_credentials"`, 없는 사용자면 404, 이미 있는 아이디거나 관리자가 남지 않게 되는 변경이면 409 로 답합니다. 내보내기와 가져오기에서 `password` 는 파일의 비밀번호, `accountPassword` 는 내 계정 비밀번호입니다.

`/api/update/install` 은 `code` 가 `not_installable`(등록된 서비스가 아님), `nothing_newer`(마지막 확인에서 새 릴리즈를 못 찾음), `install_running` 인 409, `accountPassword` 가 없으면 `code: "reauth_required"` 인 400, 틀리면 `code: "bad_credentials"` 인 403, 너무 많이 틀리면 429, 설치를 시작하지 못하면 `code: "install_failed"` 인 500 으로 답합니다.

## 릴리즈

관리자(메인테이너)용: 커밋에 `vX.Y.Z` 태그를 달고 변경 없는 워킹 트리에서 `make release` 를 실행합니다. CGO 를 끄고 `-X main.version=vX.Y.Z` 로 `net-finder-linux-amd64`, `net-finder-linux-arm64` 를 빌드하고, 첫 줄이 `# net-finder vX.Y.Z` 인 `SHA256SUMS` 를 쓴 뒤, `RELEASE_SIGNING_KEY` 가 가리키는 ed25519 개인 키(PKCS#8 PEM)로 `tools/releasesign` 이 `SHA256SUMS.sig` 를 만듭니다. Net Finder 가 확인하는 키가 아닌 키와 개발용 빌드(`-tags dev`, `GOFLAGS` 로 준 것 포함)는 거부합니다. 네 파일을 그 태그의 GitHub 릴리즈에 올리세요. 업데이트는 그 밖의 것을 받지 않습니다.

## 라이선스

이 프로젝트는 MIT 라이선스로 배포됩니다. 자세한 내용은 [LICENSE](../LICENSE)를 참조하세요.
