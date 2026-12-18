# Sitebrowser

Сайт с отдельным Chrome на каждую учётку. По умолчанию открывается на `https://ainiout.ru`.

## Установка

На сервере Ubuntu:

```bash
curl -fsSL https://raw.githubusercontent.com/SaaelCompany/Sitebrowser/cursor/browser-installer-bbe9/install.sh | sudo bash
```

Скрипт снимает Kasm Workspaces, если он ещё стоит, выпускает сертификат и создаёт учётку `owner`. Имя и пароль будут в конце вывода и в файле:

```bash
sudo cat /root/browser-password.txt
```

## Учётки

Имя латиницей, с маленькой буквы.

```bash
sudo browser-user add masha
sudo browser-user add ivan MyPass1234
sudo browser-user pass masha
sudo browser-user list
sudo browser-user del masha
```

`add` показывает пароль и дописывает его в `/root/browser-password.txt`. `del` удаляет учётку вместе с сохранёнными входами сайтов.

Одновременно работают 3 браузера. Картинка остаётся 1280×720 и растягивается на окно, так видео меньше зависает. Звук включается кнопкой «Включить звук» или первым щелчком по странице. Пока вкладка открыта, Chrome этой учётки живёт. Через 10 минут после закрытия он выключается, логины сайтов остаются.
