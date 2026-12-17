# SHERLOCK - Telefon ma'lumotlari validatsiyasi

Versiya: 1.0
Bosqich: PH-03.2
Holati: Testlar bilan tasdiqlangan
Boshlang'ich commit: ea04266

## Maqsad

Telefon raqami egasi, rozilik va avtorizatsiya
qarorlariga tegishli ma'lumot modellarini
qat'iy tekshirish.

## Amalga oshirilgan xavfsizlik mexanizmlari

- Identifikatorlarning qat'iy validatsiyasi.
- Ma'lumot turlarining aniq tekshirilishi.
- UTC vaqt formatining majburiyligi.
- Rozilik muddatining mantiqiy tekshirilishi.
- Rozilik doiralarining tekshirilishi.
- Bekor qilish vaqtining tekshirilishi.
- Avtorizatsiya qarorlarining izchilligi.
- Frozen dataclass va slots mexanizmlari.
- Xatoliklarda kiruvchi qiymatlarni oshkor qilmaslik.

## Validatsiya siyosati

Identifikatorlar:
- Minimal uzunlik: 1 belgi.
- Maksimal uzunlik: 128 belgi.
- Ruxsat etilgan belgilar: ASCII harflar,
  raqamlar, nuqta, tire va pastki chiziq.

Vaqt qiymatlari:
- Faqat datetime turi.
- Standart UTC vaqt zonasi.
- Fold qiymati 0 bo'lishi kerak.

Rozilik:
- Kamida bitta ruxsat doirasi.
- Tugash vaqti boshlanish vaqtidan keyin.
- Bekor qilish vaqti yaratilishidan oldin emas.

## Test natijalari

| Test kategoriyasi | Soni | Natija |
|---|---:|---|
| Oldingi regressiya testlari | 355 | PASS |
| Model validation | 142 | PASS |
| Boundary security | 59 | PASS |
| Jami | 556 | PASS |

## Ma'lum cheklovlar

Model validatsiyasi autentifikatsiya emas.

Telefon raqamiga haqiqiy egalikni tasdiqlash
hali amalga oshirilmagan.

Rozilik beruvchining vakolati, joriy vaqtga
nisbatan rozilik holati va maksimal amal qilish
muddati avtorizatsiya qatlamida tekshiriladi.

Frozen dataclass Python jarayoni ichida
mutlaq xavfsizlik chegarasi hisoblanmaydi.

Barcha testlarda sintetik ma'lumotlar ishlatiladi.

## Keyingi bosqich

PH-03.3 - Consent Authorization Engine.
