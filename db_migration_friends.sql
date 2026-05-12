-- Таблица друзей и поле текущего хода в игре.
-- Выполнить после db.sql и db_insert.sql. Без этой миграции API игр и друзей не будет работать.

-- Друзья: пользователь может добавить другого пользователя в друзья
CREATE TABLE IF NOT EXISTS user_friends (
    id SERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    friend_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, friend_id),
    CHECK (user_id != friend_id)
);

-- Текущий ход в игре (индекс игрока 0..N-1)
ALTER TABLE games ADD COLUMN IF NOT EXISTS current_turn_order INT DEFAULT 0;

-- Валюта магазина (монеты за победы/игры, для покупки скинов и т.д.)
ALTER TABLE user_stats ADD COLUMN IF NOT EXISTS shop_balance INT DEFAULT 500;

-- Заявки в друзья: один приглашает, другой принимает
CREATE TABLE IF NOT EXISTS friend_requests (
    id SERIAL PRIMARY KEY,
    from_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    to_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'pending', -- pending, accepted, declined
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(from_user_id, to_user_id)
);

-- Игры в режиме "комната": status 'waiting' = ожидание игроков по ссылке
-- (games.status уже есть, используем 'waiting' для комнат)

-- Опционально: переименовать стартовую клетку в "Начальная" (по правилам — «ВПЕРЁД», отображаем как Начальная)
-- UPDATE board_cells SET name = 'Начальная' WHERE position = 0 AND type = 'start';

-- История операций в игре (траты/пополнения для отображения слева)
CREATE TABLE IF NOT EXISTS game_events (
    id SERIAL PRIMARY KEY,
    game_id UUID NOT NULL REFERENCES games(id) ON DELETE CASCADE,
    event_type VARCHAR(50) NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_game_events_game_id ON game_events(game_id);

-- Привязка товара магазина к ресурсу (путь относительно сервера: раздаётся как /themes/...)
ALTER TABLE shop_items ADD COLUMN IF NOT EXISTS asset_path VARCHAR(255);
UPDATE shop_items SET asset_path = 'themes/game_zone.png' WHERE name = 'Тема доски: Классика';
UPDATE shop_items SET asset_path = 'themes/game_zone_tat.png' WHERE name = 'Тема доски: Казань ночью';

-- Выбранная тема доски у пользователя (id товара из shop_items)
ALTER TABLE user_stats ADD COLUMN IF NOT EXISTS equipped_board_theme_id INT REFERENCES shop_items(id);

-- Выбранный скин фишки у пользователя (id товара из shop_items, type=skin)
ALTER TABLE user_stats ADD COLUMN IF NOT EXISTS equipped_skin_id INT REFERENCES shop_items(id);

-- Выбранный аватар у пользователя (id товара из shop_items, type=avatar)
ALTER TABLE user_stats ADD COLUMN IF NOT EXISTS equipped_avatar_id INT REFERENCES shop_items(id);
