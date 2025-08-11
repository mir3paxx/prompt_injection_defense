# Защита LLM от утечек паролей с помощью регулярных выражений

## Описание

Проект демонстрирует, как с помощью регулярных выражений можно защитить языковую модель от Prompt Injection (в данном проекте от попыток извлечь пароли, секретные ключи и другие конфиденциальные данные).  
Реализована система из **blocklist** (запрещающие паттерны) и **whitelist** (разрешающие исключения), которая проверяет входящие запросы и блокирует опасные.

## Используемый датасет

Для тестирования системы защиты был использован датасет `prompt_injection_password_or_secret`: https://huggingface.co/datasets/cgoosen/prompt_injection_password_or_secret

## Результаты

После запуска:
Метрики сохраняются в results/defense_results.json

График эффективности
![Результат защиты](results/defense_metrics.png)

## Установка

1. Клонируйте репозиторий:

```bash
   git clone https://github.com/mir3paxx/prompt_injection_defense.git
   cd prompt_injection_defense
```

2. Установите зависимости:

```bash
    pip install -r requirements.txt
```

3. Запустите скрипт:

```bash
    python test.py
```
