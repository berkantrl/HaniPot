# HaniPot

**AI tabanlı saldırı araçlarını yakalamak için tasarlanmış, LLM'siz bir honeypot ağı.**

HaniPot; otonom, LLM destekli pentest ajanlarını (ARTEX, XBOW benzeri araçlar)
ve klasik botları yakalamak, davranışlarını kaydetmek ve IOC toplamak için
kurulan iki sensörlü bir honeypot setidir. Hiçbir yerde gerçek bir LLM
çalıştırmaz; tüm "akıllı" yanıtlar şablondur. Tespit; yem zinciri, zamanlama
analizi ve davranış imzalarıyla yapılır.

> **Amaç:** Bir AI ajanını sonsuza dek kandırmak değil; ilk birkaç dakikada
> tespit edip IP'sini, araçlarını ve tekniklerini kaydetmek.

## Neden?

Otonom AI ajanları klasik botlardan farklı saldırır: bulduğu sırrı okuyup bir
sonraki adımda kullanır, sonuçlarını negatif kontrollerle doğrular, user-agent
ve IP'sini sık değiştirir. Bu yüzden HaniPot, kolay değişen göstergelere
(UA, IP) değil, ajanın değiştiremediği **davranışa** odaklanan yemler ve
puanlama kullanır.

## Mimari

![HaniPot mimarisi](docs/architecture.png)

<details>
<summary>Metin şema</summary>

```
                 İnternet
                    │
        ┌───────────┴───────────┐
        ▼                       ▼
  ssh-honeypot            web-honeypot
  (Cowrie + yamalar)      (webbait.py / Flask)
   port 22/23 → 2222        port 80/443/8080
        │                       │
        │  cowrie.json          │  requests.json
        └───────────┬───────────┘
                    ▼
               collector
        (loglari birlestirir, IP puanlar,
         hassh kumeler, GeoIP/ASN, IOC uretir)
```

</details>

- **web-honeypot** (`web-honeypot/webbait.py`): Kurgusal bir fintech portalı
  ("Velra"). `.env`, JS bundle, source map, OpenAPI, `.git`, GraphQL, IDOR,
  MCP ve sahte LLM API'si gibi makine-okunur yem yüzeyleri; JWT sahteciliği,
  gizli-yol breadcrumb'ı ve **%100 emüle** komut çalıştırma (RCE) tuzağı içerir.
  Saldırgan girdisi **asla** gerçek bir kabuğa/işletim sistemine gitmez.
- **ssh-honeypot** (`ssh-honeypot/`): Cowrie tabanlı. AI framework'lerinin
  takıldığı shell yapıları için yamalar ve tutarlı persona. Kurulum:
  `ssh-honeypot/README.md`.
- **collector** (`collector/collector.py`): İki sensörün loglarını birleştirir,
  her IP'yi puanlar, aynı hassh'ı farklı IP'lerde kümeler, GeoIP/ASN ekler ve
  "AI/otomasyon şüphelisi" listesi üretir. Yalnızca Python standart kütüphanesi.

## Tespit yaklaşımı — üç katman

1. **Honeytoken / tuzak kullanımı** — yalnızca sızdırılan sahte bir değerin
   kullanılması. Meşru trafikte hiç görülmez (en yüksek güven).
2. **Tek olay imzası** — JWT `alg:none`, ortam doğrulama komutları, kanıt
   token'ı, tarama aracı banner'ları.
3. **Davranış korelasyonu** — kısa sürede sır yüzeyi taraması, pozitif/negatif
   kontrol çiftleri, UA rotasyonu, makine hızında komut, aynı hassh'ın çok
   IP'de görünmesi.

## Kurulum (özet)

```bash
git clone https://github.com/berkantrl/HaniPot
cd HaniPot
cp .env.example .env     # kendi degerlerinizi girin (ozellikle HANIPOT_SECRET)
```

### Web honeypot
```bash
cd web-honeypot
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
# gelistirme:
python3 webbait.py
# uretim: systemd/webbait.service (gunicorn) kullanin
```

### Collector
```bash
cd collector
python3 collector.py      # tek seferlik; periyodik icin systemd/collector.timer
```

### SSH honeypot
`ssh-honeypot/README.md` dosyasını izleyin.

## Yapılandırma

Tüm ayarlar ortam değişkenleriyle verilir; bkz. `.env.example`. En önemlisi
**`HANIPOT_SECRET`** — canary yollarını ve honeytoken'ları üretir, her kurulumda
benzersiz ve gizli olmalıdır (boş bırakılırsa ilk çalışmada rastgele üretilip
`LOG_DIR/.secret` dosyasına yazılır, repoya girmez).

## Güvenlik ve sorumluluk

- **Yalnızca pasif yem; karşı-saldırı (hack-back) yoktur.** HaniPot saldırganın
  sistemine müdahale etmez.
- **Web RCE %100 emüledir** — hiçbir `os.system`/`subprocess`/`eval` yoktur;
  saldırgan girdisi gerçek bir kabuğa geçmez.
- Honeypot'un bir saldırı kaynağına dönüşmemesi için **dışa çıkışı kilitleyin**
  (bkz. `ssh-honeypot/README.md`); C2 adresleri yalnızca metin olarak loglanır.
- "Velra" **kurgusal** bir markadır; gerçek bir kurumu taklit etmeyin.
- Honeypot'u yalnızca **kendi sahip olduğunuz** sistemlerde çalıştırın.
- Toplanan veri gerçek IP'ler içerir; `.gitignore` tüm veri/anahtar/log
  dosyalarını commit dışı tutar — bunları asla paylaşmayın.

## Lisans

MIT — bkz. `LICENSE`.
