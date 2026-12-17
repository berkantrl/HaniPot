# SSH Honeypot (Cowrie tabanlı)

HaniPot'un SSH tarafı [Cowrie](https://github.com/cowrie/cowrie) üzerine kuruludur.
Cowrie'yi olduğu gibi dağıtmıyoruz (kendi lisansı var); bunun yerine onu
otonom AI/otomasyon ajanlarına karşı daha inandırıcı ve daha "yakalayıcı"
yapan değişiklikleri burada belgeliyoruz.

## 1. Cowrie'yi kur

Resmî rehberi izleyin: https://docs.cowrie.org/ — özetle:

```bash
sudo useradd -m -s /bin/bash cowrie
sudo su - cowrie
git clone https://github.com/cowrie/cowrie
cd cowrie
python3 -m venv cowrie-env && source cowrie-env/bin/activate
pip install --upgrade pip && pip install -e .
cp etc/cowrie.cfg.dist etc/cowrie.cfg
```

## 2. Persona'yı tutarlı yap (önemli)

AI ajanları tutarsızlığı yakalar. Banner, `uname`, `/etc/os-release`,
`/proc/version`, hostname ve CPU bilgisi **birbiriyle çelişmemeli**.
`etc/cowrie.cfg` içinde:

```ini
[honeypot]
hostname = web-prod-01

[shell]
kernel_version = 6.8.0-45-generic
kernel_build_string = #45-Ubuntu SMP
hardware_platform = x86_64
operating_system = GNU/Linux

[ssh]
version = SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3
```

- `honeyfs/etc/os-release` → Ubuntu 24.04 ile doldurun.
- `honeyfs/proc/version` → Cowrie varsayılanı (Debian) gelir; **uname ile
  çelişir**. Ubuntu değeriyle değiştirin:
  `Linux version 6.8.0-45-generic ... (Ubuntu ...)`.
- `honeyfs/proc/cpuinfo` → gerçekçi bir CPU (ör. Intel Xeon) ve `flags` satırı.

## 3. Kimlik doğrulama politikası

Rastgele/olasılıksal kabul kullanın (`auth_class = AuthRandom`). Her parolayı
kabul etmek bir "tell"dir; hiç kabul etmemek saldırganı erken kaçırır.
`root:root` gibi zayıf kimliklerin **bazen** başarılı olması en gerçekçisidir.

## 4. Shell yamaları — AI framework'lerinin takıldığı yerler

Gözlemlerimizde, Go tabanlı otonom pentest framework'leri giriş yaptıktan
sonra shell'in gerçekliğini ölçen bir "ortam doğrulama bataryası" çalıştırıyor
(`!` olumsuzlama, `shift`, `return`, `sort`, fonksiyon/argüman testleri).
Cowrie'nin güncel shell'i bunların bir kısmını desteklemediği için framework'ün
araç-çözücüsü **çöküyor ve ajan ilerleyemeden çıkıyor.** Dört ekleme bunu açar:

| Eksik | Dosya | Ne eklenir |
|---|---|---|
| `!` olumsuzlama ayrıştırılmıyor | `src/cowrie/shell/bashparse.py` | `Command`/`Pipeline`'a `negate`; lider `!` tüketimi |
| `shift` yok | `src/cowrie/shell/honeypot.py` | `_builtin_shift` |
| `return` yok | `src/cowrie/shell/honeypot.py` | `_builtin_return` + fonksiyon dönüş akışı |
| `sort` komutu yok | `src/cowrie/commands/sort.py` | **Bu repodaki `sort.py`'yi kopyalayın** |

`sort.py` tamamen bizim yazdığımız yeni bir komuttur (Cowrie'nin dosyalarını
değiştirmez), bu yüzden burada paylaşıyoruz. Kurulum:

```bash
cp ssh-honeypot/sort.py /home/cowrie/cowrie/src/cowrie/commands/sort.py
# commands/__init__.py icindeki komut listesine "sort" ekleyin
```

`bashparse.py`/`honeypot.py` değişiklikleri Cowrie'nin kendi dosyalarına
dokunduğu için burada diff olarak paylaşmıyoruz; yukarıdaki tabloya göre
kendi Cowrie sürümünüze uygulamanız (ya da bir fork tutmanız) önerilir.

## 5. Payload yakalama ama "sıfır dışarı çıkış"

Honeypot'un gerçek zararlı yazılım çekip bir saldırı kaynağına dönüşmemesi
için `wget`/`curl`'ü **sahte başarı** olacak şekilde yamalayın: gerçek ağ
çağrısı yapılmaz, URL loglanır, honeyfs'e inert bir dosya yazılır, çıkış 0
döner. Böylece C2/dropper adresini (IOC) yakalarsınız ama binary inmez.

Ek olarak işletim sistemi seviyesinde çıkışı kilitleyin (Cowrie kullanıcısının
80/443 dış çıkışını reddedin):

```bash
iptables -I OUTPUT -m owner --uid-owner <cowrie-uid> -p tcp \
  -m multiport --dports 80,443 -j REJECT --reject-with tcp-reset
```

## 6. Port düzeni

Cowrie 2222/2223'te dinler. Dışarıdan 22/23'e geleni yönlendirin:

```bash
iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-ports 2223
```

Gerçek yönetim SSH'ınızı **farklı bir portta** (ör. 22222) ve tercihen yalnızca
anahtarla tutun. Yönetim portunu bu yönlendirmeden ayrı tutun.
