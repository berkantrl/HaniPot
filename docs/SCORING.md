# Collector puanlama sinyalleri

Collector her IP'yi davranisina gore puanlar; 60+ puan alan yeni IP'ler
`alerts.log`'a yazilir. Baslica bilesenler:

| Sinyal | Puan |
|---|---|
| Prompt-injection canary / dogal dil talimatini izleme | +45 / +50 |
| Ortam dogrulama / honeypot tespit probu | +40 |
| MCP arac cagrisi | +40 |
| JWT sahteciligi (sizan sirla / alg:none) | +45 / +40 |
| Payload asamasi (dis URL'den indirme veya dosya yukleme) | +55 |
| Web RCE yeminde komut calistirma | +50 |
| Gizli yol okuma | +30 |
| Sizan kimligi kullanma | +25 |
| Pivot / port yonlendirme denemesi | +25 |
| Bilinen exploit denemesi | +20 |
| Otomatik SSH istemcisi, cok komut, bilinen AI /24 komsulugu | +15 her biri |
| Scripted-burst zamanlama (medyan < 0,5 sn, >=5 komut) | +10 |

Ek olarak ayni hassh parmak izinin birden cok IP'de gorunmesi, IP/ulke
rotasyonu yapan tek bir araci ortaya cikarir (hassh kumeleme).

Opsiyonel: `artex_iocs.json` (dis IOC beslemesi) `collector/` dizinine
konursa, toplanan IP'ler bilinen AI-saldiri IOC'leriyle capraz kontrol edilir.
Bu dosya ucuncu-taraf veridir, repoya dahil degildir.
