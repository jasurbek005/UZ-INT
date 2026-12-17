# SHERLOCK | UZ-INT

### Kiberrazvedka va axborot xavfsizligi tadqiqot platformasi

![Python](https://img.shields.io/badge/Python-3.14-blue)
![Aiogram](https://img.shields.io/badge/Aiogram-3.34-blue)
![Testlar](https://img.shields.io/badge/Testlar-556%20PASS-brightgreen)
![Holati](https://img.shields.io/badge/Holati-Rivojlantirilmoqda-orange)

## Loyiha haqida

SHERLOCK — ochiq manbalar asosida axborot tahlili,
kiberrazvedka, texnik ma'lumotlarni o'rganish va
axborot tizimlari xavfsizligini baholash uchun
Python dasturlash tilida ishlab chiqilayotgan platforma.

Loyiha Telegram bot va mustaqil xavfsizlik
tahlili modullaridan tashkil topgan.

## Loyihaning maqsadi

- Ochiq manbalardan texnik ma'lumotlarni tahlil qilish.
- Axborot tizimlaridagi xavfsizlik muammolarini aniqlash.
- Xavflarni baholash va tasniflash.
- Raqamli dalillarning yaxlitligini tekshirish.
- Xavfsizlik hodisalarini audit qilish.
- Tahliliy hisobotlarni shakllantirish.

## Platforma imkoniyatlari

| Modul | Holati |
|---|---|
| Telefon raqami metama'lumotlari tahlili | Tayyor |
| Elektron pochta tahlili | Tayyor |
| DNS xavfsizligi tahlili | Tayyor |
| Avtorizatsiya tizimi | Tayyor |
| Axborot aktivlari inventarizatsiyasi | Tayyor |
| Raqamli dalillar yaxlitligi | Tayyor |
| Xavfsizlik konfiguratsiyasi tahlili | Tayyor |
| Xavflarni baholash | Tayyor |
| Xesh zanjiriga asoslangan audit | Tayyor |
| Xavfsizlik hisobotlari | Tayyor |
| Rozilik ma'lumotlari modellari | Tayyor |
| Rozilik asosidagi kontakt teglari | Ishlab chiqilmoqda |
| Telefon raqami reputatsiyasi | Rejalashtirilgan |

Xavfsizlik modullari hozircha backend darajasida
ishlaydi. Telegram bot bilan to'liq integratsiya
qilish ishlari davom etmoqda.

## Xavfsizlik arxitekturasi

- Standart holatda ruxsatni rad etish (Deny-by-default).
- SHA-256 orqali dalillar yaxlitligini tekshirish.
- Xesh zanjiriga asoslangan audit jurnallari.
- Audit xatolarida operatsiyani bloklash (Fail-closed).
- JSON ma'lumotlarini qat'iy tekshirish.
- Parallel operatsiyalar xavfsizligini tekshirish.
- Foydalanuvchi roziligiga asoslangan maxfiylik.
- Maxfiy kalitlar va tokenlarni himoyalash.

## Foydalanilgan texnologiyalar

- Python
- Aiogram
- Phonenumbers
- HTTPX
- Pydantic
- DNSPython
- Pytest
- Git va GitHub
- Gitleaks

## Loyiha tuzilishi

    UZ-INT/
    ├── bot/          Telegram bot
    ├── modules/      Tahlil modullari
    ├── core/         Xavfsizlik yadrosi
    ├── security/     Himoya va audit
    ├── database/     Ma'lumotlar bazasi
    ├── reports/      Hisobotlar
    ├── tests/        Avtomatlashtirilgan testlar
    └── docs/         Texnik hujjatlar

## Test va xavfsizlik natijalari

Oxirgi tasdiqlangan ishlab chiqish bosqichi:

- 556 ta avtomatlashtirilgan test muvaffaqiyatli.
- Gitleaks tekshiruvida qolgan topilmalar: 0.
- Bitta sun'iy test qiymati false positive sifatida tasdiqlangan.
- GitHub bilan sinxronizatsiya muvaffaqiyatli.

Testlarni ishga tushirish:

    python -m pytest -q

## Maxfiylik va mas'uliyatli foydalanish

Platforma qonuniy va ruxsat etilgan xavfsizlik
tadqiqotlari, ta'lim laboratoriyalari hamda
axborot tizimlarini himoyalash uchun mo'ljallangan.

Shaxsiy ma'lumotlardan ruxsatsiz foydalanish,
maxfiy kontakt bazalarini yig'ish va noqonuniy
ma'lumotlar manbalaridan foydalanish ko'zda tutilmagan.

## Loyihaning rivojlanish holati

Loyiha faol rivojlantirilmoqda.

Asosiy main branchda Telegram botning dastlabki
versiyasi joylashgan. Kengaytirilgan xavfsizlik
modullari alohida development branchlarda saqlanadi.

## Muallif

Jasurbek Hasanov

Axborot xavfsizligi va kiberxavfsizlik tadqiqotlari.
