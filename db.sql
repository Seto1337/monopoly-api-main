create database monopoly_db;

-- =========================
-- EXTENSIONS
-- =========================
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- =========================
-- ROLES
-- =========================
CREATE TABLE roles (
    id SERIAL PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL
);

INSERT INTO roles (name) VALUES ('USER'), ('ADMIN');


-- =========================
-- USERS
-- =========================
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role_id INT NOT NULL REFERENCES roles(id),
    is_blocked BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- =========================
-- USER STATS
-- =========================
CREATE TABLE user_stats (
    id SERIAL PRIMARY KEY,
    user_id UUID UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    games_played INT DEFAULT 0,
    games_won INT DEFAULT 0,
    total_money_earned BIGINT DEFAULT 0
);


-- =========================
-- BOARD CELLS
-- =========================
CREATE TABLE board_cells (
    id SERIAL PRIMARY KEY,
    position INT UNIQUE NOT NULL, -- 0-39
    type VARCHAR(50) NOT NULL,    -- property, railroad, utility, tax, chance, chest, start, jail, go_to_jail, free_parking
    name VARCHAR(150) NOT NULL,

    price INT,
    rent_base INT,
    rent_1_house INT,
    rent_2_house INT,
    rent_3_house INT,
    rent_4_house INT,
    rent_hotel INT,
    house_price INT,

    color_group VARCHAR(50),
    tax_amount INT,

    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- =========================
-- CHANCE CARDS
-- =========================
CREATE TABLE chance_cards (
    id SERIAL PRIMARY KEY,
    description TEXT NOT NULL,
    action_type VARCHAR(50) NOT NULL, -- move, pay, receive, jail, move_to, etc
    value INT,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- =========================
-- CHEST CARDS (КАЗНА)
-- =========================
CREATE TABLE chest_cards (
    id SERIAL PRIMARY KEY,
    description TEXT NOT NULL,
    action_type VARCHAR(50) NOT NULL,
    value INT,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- =========================
-- SHOP ITEMS
-- =========================
CREATE TABLE shop_items (
    id SERIAL PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    type VARCHAR(50) NOT NULL, -- skin, avatar, theme
    price INT NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- =========================
-- USER INVENTORY
-- =========================
CREATE TABLE user_inventory (
    id SERIAL PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    item_id INT REFERENCES shop_items(id) ON DELETE CASCADE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- =========================
-- GAMES
-- =========================
CREATE TABLE games (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    status VARCHAR(50) NOT NULL DEFAULT 'active', -- waiting, active, finished
    created_by UUID REFERENCES users(id),
    winner_id UUID REFERENCES users(id),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMP
);


-- =========================
-- GAME PLAYERS
-- =========================
CREATE TABLE game_players (
    id SERIAL PRIMARY KEY,
    game_id UUID REFERENCES games(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id),
    is_bot BOOLEAN DEFAULT FALSE,
    position INT DEFAULT 0,
    balance INT DEFAULT 1500,
    is_bankrupt BOOLEAN DEFAULT FALSE,
    turn_order INT NOT NULL
);


-- =========================
-- GAME PROPERTIES
-- =========================
CREATE TABLE game_properties (
    id SERIAL PRIMARY KEY,
    game_id UUID REFERENCES games(id) ON DELETE CASCADE,
    property_id INT REFERENCES board_cells(id),
    owner_player_id INT REFERENCES game_players(id),
    houses_count INT DEFAULT 0,
    has_hotel BOOLEAN DEFAULT FALSE,
    is_mortgaged BOOLEAN DEFAULT FALSE
);


-- =========================
-- CHAT MESSAGES
-- =========================
CREATE TABLE chat_messages (
    id SERIAL PRIMARY KEY,
    game_id UUID REFERENCES games(id) ON DELETE CASCADE,
    player_id INT REFERENCES game_players(id),
    message TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);