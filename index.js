const express = require('express');
const path = require('path');
const fs = require('fs');
const { Pool } = require('pg');
const bodyParser = require('body-parser');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const app = express();
const port = 5000;

app.use(bodyParser.json());
app.use(cors({ origin: ['http://localhost:3000', 'http://localhost:5000'], credentials: true }));

// Статика: картинки по типам
const sourseDir = path.join(__dirname, 'sourse');
['themes', 'skins', 'avatars'].forEach((dir) => {
  const full = path.join(sourseDir, dir);
  if (!fs.existsSync(full)) fs.mkdirSync(full, { recursive: true });
});
app.use('/themes', express.static(path.join(sourseDir, 'themes')));
app.use('/skins', express.static(path.join(sourseDir, 'skins')));
app.use('/avatars', express.static(path.join(sourseDir, 'avatars')));

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });

const pool = new Pool({
  user: 'postgres',
  host: 'localhost',
  database: 'monopoly_db',
  password: '1234',
  port: 5432,
});

const JWT_SECRET = process.env.JWT_SECRET || 'your_very_strong_secret_key_here';

const authenticateJWT = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (token) {
    jwt.verify(token, JWT_SECRET, (err, payload) => {
      if (err) return res.status(403).json({ error: 'Токен недействителен' });
      req.user = payload;
      next();
    });
  } else {
    res.status(401).json({ error: 'Требуется авторизация' });
  }
};

const getUserId = (req) => req.user?.id;

const requireAdmin = async (req, res, next) => {
  if (!req.user?.id) return res.status(401).json({ error: 'Требуется авторизация' });
  const r = await pool.query('SELECT r.name AS role_name FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = $1', [req.user.id]);
  if (r.rows.length === 0 || (r.rows[0].role_name || '').toUpperCase() !== 'ADMIN') {
    return res.status(403).json({ error: 'Доступ только для администратора' });
  }
  next();
};

// ---------- Публичные: данные для игры (можно отдавать без авторизации для главной/правил) ----------
app.get('/api/board-cells', async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM board_cells ORDER BY position');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/chance-cards', async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM chance_cards WHERE is_active = TRUE ORDER BY id');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/chest-cards', async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM chest_cards WHERE is_active = TRUE ORDER BY id');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/shop-items', async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM shop_items WHERE is_active = TRUE ORDER BY id');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------- Регистрация и вход ----------
app.post('/api/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    if (!username || !email || !password) {
      return res.status(400).json({ error: 'Укажите username, email и пароль' });
    }
    const roleUser = await pool.query("SELECT id FROM roles WHERE name = 'USER' LIMIT 1");
    const roleId = roleUser.rows[0]?.id || 1;

    const exists = await pool.query('SELECT id FROM users WHERE email = $1 OR username = $2', [email, username]);
    if (exists.rows.length > 0) {
      return res.status(400).json({ error: 'Пользователь с таким email или именем уже существует' });
    }

    const hash = await bcrypt.hash(password, 10);
    const userResult = await pool.query(
      `INSERT INTO users (username, email, password_hash, role_id)
       VALUES ($1, $2, $3, $4)
       RETURNING id, username, email, role_id, created_at`,
      [username, email, hash, roleId]
    );
    const user = userResult.rows[0];
    await pool.query('INSERT INTO user_stats (user_id) VALUES ($1)', [user.id]);

    const token = jwt.sign(
      { id: user.id, username: user.username, email: user.email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    res.status(201).json({ token, user: { id: user.id, username: user.username, email: user.email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { login, password } = req.body;
    if (!login || !password) {
      return res.status(400).json({ error: 'Укажите логин (email или username) и пароль' });
    }
    const userResult = await pool.query(
      'SELECT u.id, u.username, u.email, u.password_hash, u.role_id FROM users u WHERE u.email = $1 OR u.username = $2',
      [login, login]
    );
    if (userResult.rows.length === 0) {
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }
    const user = userResult.rows[0];
    if (user.is_blocked) {
      return res.status(403).json({ error: 'Аккаунт заблокирован' });
    }
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Неверный логин или пароль' });

    const token = jwt.sign(
      { id: user.id, username: user.username, email: user.email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    res.json({
      token,
      user: { id: user.id, username: user.username, email: user.email },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

// ---------- Текущий пользователь (защищённо) ----------
app.get('/api/me', authenticateJWT, async (req, res) => {
  try {
    const userResult = await pool.query(
      'SELECT u.id, u.username, u.email, u.role_id, r.name AS role_name FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = $1',
      [getUserId(req)]
    );
    if (userResult.rows.length === 0) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }
    const userId = getUserId(req);
    let stats = { games_played: 0, games_won: 0, total_money_earned: 0, shop_balance: 500 };
    let equipped_theme = null;
    let equipped_skin = null;
    let equipped_avatar = null;
    try {
      const statsResult = await pool.query(
        `SELECT us.games_played, us.games_won, us.total_money_earned, COALESCE(us.shop_balance, 500) AS shop_balance,
                us.equipped_board_theme_id, si.name AS equipped_theme_name, si.asset_path AS equipped_theme_asset_path,
                us.equipped_skin_id, si_skin.name AS equipped_skin_name, si_skin.asset_path AS equipped_skin_asset_path,
                us.equipped_avatar_id, si_av.name AS equipped_avatar_name, si_av.asset_path AS equipped_avatar_asset_path
         FROM user_stats us
         LEFT JOIN shop_items si ON si.id = us.equipped_board_theme_id
         LEFT JOIN shop_items si_skin ON si_skin.id = us.equipped_skin_id
         LEFT JOIN shop_items si_av ON si_av.id = us.equipped_avatar_id
         WHERE us.user_id = $1`,
        [userId]
      );
      const row = statsResult.rows[0];
      if (row) {
        stats = { games_played: row.games_played, games_won: row.games_won, total_money_earned: row.total_money_earned, shop_balance: row.shop_balance ?? 500 };
        if (row.equipped_board_theme_id && row.equipped_theme_asset_path) {
          equipped_theme = { id: row.equipped_board_theme_id, name: row.equipped_theme_name, asset_path: row.equipped_theme_asset_path };
        }
        if (row.equipped_skin_id && row.equipped_skin_asset_path) {
          equipped_skin = { id: row.equipped_skin_id, name: row.equipped_skin_name, asset_path: row.equipped_skin_asset_path };
        }
        if (row.equipped_avatar_id && row.equipped_avatar_asset_path) {
          equipped_avatar = { id: row.equipped_avatar_id, name: row.equipped_avatar_name, asset_path: row.equipped_avatar_asset_path };
        }
      }
    } catch (statsErr) {
      if (statsErr.code === '42703') {
        const fallback = await pool.query(
          'SELECT games_played, games_won, total_money_earned, COALESCE(shop_balance, 500), equipped_board_theme_id FROM user_stats WHERE user_id = $1',
          [userId]
        );
        const row = fallback.rows[0];
        if (row) stats = { games_played: row.games_played, games_won: row.games_won, total_money_earned: row.total_money_earned, shop_balance: row.shop_balance ?? 500 };
        if (row && row.equipped_board_theme_id) {
          const th = await pool.query('SELECT id, name, asset_path FROM shop_items WHERE id = $1', [row.equipped_board_theme_id]);
          if (th.rows[0]) equipped_theme = th.rows[0];
        }
      } else {
        throw statsErr;
      }
    }
    res.json({ user: userResult.rows[0], stats, equipped_theme, equipped_skin, equipped_avatar });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------- Друзья ----------
app.get('/api/friends', authenticateJWT, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT u.id, u.username, u.email,
              COALESCE(us.games_played, 0) AS games_played, COALESCE(us.games_won, 0) AS games_won,
              si.asset_path AS avatar_asset_path
       FROM user_friends f
       JOIN users u ON u.id = f.friend_id
       LEFT JOIN user_stats us ON us.user_id = u.id
       LEFT JOIN shop_items si ON si.id = us.equipped_avatar_id
       WHERE f.user_id = $1
       ORDER BY u.username`,
      [getUserId(req)]
    );
    res.json(r.rows.map((row) => ({
      id: row.id,
      username: row.username,
      email: row.email,
      games_played: row.games_played ?? 0,
      games_won: row.games_won ?? 0,
      avatar_asset_path: row.avatar_asset_path || null,
    })));
  } catch (err) {
    if (err.code === '42P01') {
      return res.status(500).json({ error: 'Таблица user_friends не найдена. Выполните db_migration_friends.sql' });
    }
    res.status(500).json({ error: err.message });
  }
});

// Пригласить в друзья (отправить заявку)
app.post('/api/friends/invite', authenticateJWT, async (req, res) => {
  try {
    const { username } = req.body;
    if (!username) return res.status(400).json({ error: 'Укажите username' });
    const toUser = await pool.query('SELECT id FROM users WHERE username = $1', [username]);
    if (toUser.rows.length === 0) return res.status(404).json({ error: 'Пользователь не найден' });
    const toUserId = toUser.rows[0].id;
    if (toUserId === getUserId(req)) return res.status(400).json({ error: 'Нельзя пригласить себя' });
    const already = await pool.query('SELECT 1 FROM user_friends WHERE (user_id = $1 AND friend_id = $2) OR (user_id = $2 AND friend_id = $1)', [getUserId(req), toUserId]);
    if (already.rows.length > 0) return res.status(400).json({ error: 'Уже в друзьях' });
    await pool.query(
      `INSERT INTO friend_requests (from_user_id, to_user_id, status) VALUES ($1, $2, 'pending')
       ON CONFLICT (from_user_id, to_user_id) DO UPDATE SET status = 'pending'`,
      [getUserId(req), toUserId]
    );
    const u = await pool.query('SELECT id, username, email FROM users WHERE id = $1', [toUserId]);
    res.status(201).json(u.rows[0]);
  } catch (err) {
    if (err.code === '42P01') return res.status(500).json({ error: 'Выполните db_migration_friends.sql' });
    res.status(500).json({ error: err.message });
  }
});

// Входящие заявки в друзья
app.get('/api/friends/requests', authenticateJWT, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT fr.id, fr.from_user_id, fr.status, fr.created_at, u.username
       FROM friend_requests fr
       JOIN users u ON u.id = fr.from_user_id
       WHERE fr.to_user_id = $1 AND fr.status = 'pending'
       ORDER BY fr.created_at DESC`,
      [getUserId(req)]
    );
    res.json(r.rows.map((x) => ({ id: x.id, from_user_id: x.from_user_id, username: x.username, created_at: x.created_at })));
  } catch (err) {
    if (err.code === '42P01') return res.status(500).json({ error: 'Выполните db_migration_friends.sql' });
    res.status(500).json({ error: err.message });
  }
});

// Принять заявку
app.post('/api/friends/requests/:id/accept', authenticateJWT, async (req, res) => {
  try {
    const r = await pool.query(
      'SELECT * FROM friend_requests WHERE id = $1 AND to_user_id = $2 AND status = $3',
      [req.params.id, getUserId(req), 'pending']
    );
    if (r.rows.length === 0) return res.status(404).json({ error: 'Заявка не найдена' });
    const fr = r.rows[0];
    await pool.query('UPDATE friend_requests SET status = $1 WHERE id = $2', ['accepted', fr.id]);
    await pool.query(
      'INSERT INTO user_friends (user_id, friend_id) VALUES ($1, $2), ($2, $1) ON CONFLICT DO NOTHING',
      [fr.from_user_id, fr.to_user_id]
    );
    res.json({ ok: true });
  } catch (err) {
    if (err.code === '42P01') return res.status(500).json({ error: 'Выполните db_migration_friends.sql' });
    res.status(500).json({ error: err.message });
  }
});

// Отклонить заявку
app.post('/api/friends/requests/:id/decline', authenticateJWT, async (req, res) => {
  try {
    const r = await pool.query(
      'UPDATE friend_requests SET status = $1 WHERE id = $2 AND to_user_id = $3 AND status = $4 RETURNING id',
      ['declined', req.params.id, getUserId(req), 'pending']
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'Заявка не найдена' });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Добавить в друзья напрямую (оставлено для совместимости; предпочтительно invite)
app.post('/api/friends', authenticateJWT, async (req, res) => {
  try {
    const { username } = req.body;
    if (!username) return res.status(400).json({ error: 'Укажите username друга' });
    const friend = await pool.query('SELECT id FROM users WHERE username = $1', [username]);
    if (friend.rows.length === 0) return res.status(404).json({ error: 'Пользователь не найден' });
    const friendId = friend.rows[0].id;
    if (friendId === getUserId(req)) return res.status(400).json({ error: 'Нельзя добавить себя' });
    await pool.query(
      `INSERT INTO user_friends (user_id, friend_id) VALUES ($1, $2), ($2, $1) ON CONFLICT (user_id, friend_id) DO NOTHING`,
      [getUserId(req), friendId]
    );
    const added = await pool.query('SELECT id, username, email FROM users WHERE id = $1', [friendId]);
    res.status(201).json(added.rows[0]);
  } catch (err) {
    if (err.code === '42P01') return res.status(500).json({ error: 'Таблица user_friends не найдена. Выполните db_migration_friends.sql' });
    if (err.code === '23505') return res.status(400).json({ error: 'Уже в друзьях' });
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/friends/:friendId', authenticateJWT, async (req, res) => {
  try {
    const r = await pool.query(
      'DELETE FROM user_friends WHERE user_id = $1 AND friend_id = $2 RETURNING id',
      [getUserId(req), req.params.friendId]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'Запись не найдена' });
    res.status(204).send();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------- Игры ----------
const PURCHASABLE_TYPES = ['property', 'railroad', 'utility'];

app.post('/api/games', authenticateJWT, async (req, res) => {
  try {
    const { mode, botCount = 2, friendIds = [], action } = req.body;
    const userId = getUserId(req);

    // Комната для игры с друзьями по ссылке: только создаём комнату (waiting), один игрок
    if (mode === 'friends' && action === 'create') {
      const gameResult = await pool.query(
        `INSERT INTO games (created_by, status, current_turn_order)
         VALUES ($1, 'waiting', 0)
         RETURNING id, status, current_turn_order`,
        [userId]
      );
      const game = gameResult.rows[0];
      const gameId = game.id;
      await pool.query(
        `INSERT INTO game_players (game_id, user_id, is_bot, position, balance, turn_order)
         VALUES ($1, $2, FALSE, 0, 1500, 0)`,
        [gameId, userId]
      );
      const cells = await pool.query(
        "SELECT id FROM board_cells WHERE type IN ('property','railroad','utility')"
      );
      for (const c of cells.rows) {
        await pool.query(
          'INSERT INTO game_properties (game_id, property_id, owner_player_id) VALUES ($1, $2, NULL)',
          [gameId, c.id]
        );
      }
      return res.status(201).json({
        game: { id: game.id, status: game.status, current_turn_order: 0 },
        players: [{ username: req.user.username, turn_order: 0 }],
      });
    }

    const gameResult = await pool.query(
      `INSERT INTO games (created_by, status, current_turn_order)
       VALUES ($1, 'active', 0)
       RETURNING id, status, current_turn_order`,
      [userId]
    );
    const game = gameResult.rows[0];
    const gameId = game.id;

    const players = [];
    if (mode === 'bots') {
      const human = await pool.query(
        `INSERT INTO game_players (game_id, user_id, is_bot, position, balance, turn_order)
         VALUES ($1, $2, FALSE, 0, 1500, 0) RETURNING id, game_id, user_id, is_bot, position, balance, turn_order`,
        [gameId, userId]
      );
      players.push({ ...human.rows[0], username: req.user.username });
      for (let i = 0; i < Math.min(3, Math.max(1, botCount)); i++) {
        const bot = await pool.query(
          `INSERT INTO game_players (game_id, user_id, is_bot, position, balance, turn_order)
           VALUES ($1, NULL, TRUE, 0, 1500, $2) RETURNING id, game_id, user_id, is_bot, position, balance, turn_order`,
          [gameId, i + 1]
        );
        players.push({ ...bot.rows[0], username: `Бот${i + 1}` });
      }
    } else {
      const allIds = [userId, ...friendIds].slice(0, 4);
      const uniq = [...new Set(allIds)];
      const users = await pool.query('SELECT id, username FROM users WHERE id = ANY($1)', [uniq]);
      const nameMap = Object.fromEntries(users.rows.map((u) => [u.id, u.username]));
      for (let i = 0; i < uniq.length; i++) {
        const uid = uniq[i];
        const p = await pool.query(
          `INSERT INTO game_players (game_id, user_id, is_bot, position, balance, turn_order)
           VALUES ($1, $2, FALSE, 0, 1500, $3) RETURNING id, game_id, user_id, is_bot, position, balance, turn_order`,
          [gameId, uid, i]
        );
        players.push({ ...p.rows[0], username: nameMap[uid] || 'Игрок' });
      }
    }

    const cells = await pool.query(
      "SELECT id FROM board_cells WHERE type IN ('property','railroad','utility')"
    );
    for (const c of cells.rows) {
      await pool.query(
        'INSERT INTO game_properties (game_id, property_id, owner_player_id) VALUES ($1, $2, NULL)',
        [gameId, c.id]
      );
    }

    if (game.status === 'active') {
      await incrementGamesPlayedForGame(gameId);
    }

    res.status(201).json({
      game: { id: gameId, status: game.status, current_turn_order: 0 },
      players: players.map((p) => ({ id: p.id, username: p.username, position: p.position, balance: p.balance, is_bot: p.is_bot, turn_order: p.turn_order })),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

// Присоединиться к комнате по ссылке
app.post('/api/games/:id/join', authenticateJWT, async (req, res) => {
  try {
    const gameId = req.params.id;
    const game = await getGameState(gameId);
    if (!game) return res.status(404).json({ error: 'Игра не найдена' });
    if (game.status !== 'waiting') return res.status(400).json({ error: 'К комнате нельзя присоединиться' });
    const players = await pool.query('SELECT id, user_id FROM game_players WHERE game_id = $1', [gameId]);
    if (players.rows.some((p) => p.user_id === getUserId(req))) return res.status(400).json({ error: 'Вы уже в игре' });
    if (players.rows.length >= 4) return res.status(400).json({ error: 'Комната заполнена' });
    const turnOrder = players.rows.length;
    await pool.query(
      `INSERT INTO game_players (game_id, user_id, is_bot, position, balance, turn_order)
       VALUES ($1, $2, FALSE, 0, 1500, $3)`,
      [gameId, getUserId(req), turnOrder]
    );
    const newCount = players.rows.length + 1;
    if (newCount >= 2) {
      await pool.query("UPDATE games SET status = 'active' WHERE id = $1", [gameId]);
      await incrementGamesPlayedForGame(gameId);
    }
    const state = await fetchFullState(gameId);
    state.game.created_by = game.created_by;
    res.status(201).json(state);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

function getGameState(gameId) {
  return pool.query(
    `SELECT g.id, g.status, g.current_turn_order, g.winner_id, g.created_by
     FROM games g WHERE g.id = $1`,
    [gameId]
  ).then((r) => r.rows[0]);
}

async function addGameEvent(gameId, eventType, payload) {
  try {
    await pool.query(
      'INSERT INTO game_events (game_id, event_type, payload) VALUES ($1, $2, $3)',
      [gameId, eventType, JSON.stringify(payload)]
    );
  } catch (e) {
    console.error('addGameEvent', e);
  }
}

/** Увеличить счётчик сыгранных игр на 1 для всех человеческих игроков в этой игре */
async function incrementGamesPlayedForGame(gameId) {
  try {
    await pool.query(
      `UPDATE user_stats us SET games_played = COALESCE(us.games_played, 0) + 1
       FROM game_players gp WHERE gp.game_id = $1 AND gp.user_id IS NOT NULL AND us.user_id = gp.user_id`,
      [gameId]
    );
  } catch (e) {
    console.error('incrementGamesPlayedForGame', e);
  }
}

function canMakeMove(game, players, req) {
  const userId = getUserId(req);
  const currentOrder = game.current_turn_order != null ? game.current_turn_order : 0;
  const currentPlayer = players.rows[currentOrder];
  if (!currentPlayer) return false;
  return currentPlayer.user_id === userId;
}

async function runBotTurns(gameId) {
  const game = await getGameState(gameId);
  if (!game || game.status !== 'active') return;
  const players = await pool.query('SELECT * FROM game_players WHERE game_id = $1 ORDER BY turn_order', [gameId]);
  const numPlayers = players.rows.length;
  let order = game.current_turn_order != null ? game.current_turn_order : 0;
  let current = players.rows[order];
  while (current && current.is_bot && !current.is_bankrupt) {
    const d1 = Math.floor(Math.random() * 6) + 1;
    const d2 = Math.floor(Math.random() * 6) + 1;
    const s = d1 + d2;
    let pos = (current.position + s) % 40;
    let bal = current.balance;
    if (pos <= current.position && current.position !== 0) bal += 200;
    await pool.query('UPDATE game_players SET position = $1, balance = $2 WHERE id = $3', [pos, bal, current.id]);
    const cellRes = await pool.query('SELECT * FROM board_cells WHERE position = $1', [pos]);
    const c = cellRes.rows[0];
    if (c && PURCHASABLE_TYPES.includes(c.type)) {
      const pr = await pool.query('SELECT * FROM game_properties WHERE game_id = $1 AND property_id = $2', [gameId, c.id]);
      if (pr.rows[0] && pr.rows[0].owner_player_id == null && bal >= (c.price || 0) && Math.random() > 0.5) {
        await pool.query('UPDATE game_properties SET owner_player_id = $1 WHERE game_id = $2 AND property_id = $3', [current.id, gameId, c.id]);
        await pool.query('UPDATE game_players SET balance = balance - $1 WHERE id = $2', [c.price || 0, current.id]);
      }
    }
    order = (order + 1) % numPlayers;
    await pool.query('UPDATE games SET current_turn_order = $1 WHERE id = $2', [order, gameId]);
    const nextPl = await pool.query('SELECT * FROM game_players WHERE game_id = $1 ORDER BY turn_order', [gameId]);
    current = nextPl.rows[order];
  }
}

app.get('/api/games/:id', authenticateJWT, async (req, res) => {
  try {
    const game = await getGameState(req.params.id);
    if (!game) return res.status(404).json({ error: 'Игра не найдена' });
    const players = await pool.query(
      'SELECT id, user_id, is_bot, turn_order FROM game_players WHERE game_id = $1 ORDER BY turn_order',
      [req.params.id]
    );
    const isParticipant = players.rows.some((p) => p.user_id === getUserId(req));
    if (game.status === 'waiting' && !isParticipant) {
      return res.json({
        game: { id: game.id, status: 'waiting', created_by: game.created_by },
        canJoin: true,
        players_count: players.rows.length,
      });
    }
    const playersFull = await pool.query(
      `SELECT gp.id, gp.user_id, gp.is_bot, gp.position, gp.balance, gp.is_bankrupt, gp.turn_order,
              u.username, si_skin.asset_path AS skin_asset_path
       FROM game_players gp
       LEFT JOIN users u ON u.id = gp.user_id
       LEFT JOIN user_stats us ON us.user_id = gp.user_id
       LEFT JOIN shop_items si_skin ON si_skin.id = us.equipped_skin_id
       WHERE gp.game_id = $1 ORDER BY gp.turn_order`,
      [req.params.id]
    );
    const props = await pool.query(
      `SELECT gp.property_id, gp.owner_player_id, gp.houses_count, gp.has_hotel, gp.is_mortgaged
       FROM game_properties gp WHERE gp.game_id = $1`,
      [req.params.id]
    );
    const ownership = {};
    props.rows.forEach((r) => {
      ownership[r.property_id] = {
        owner_player_id: r.owner_player_id,
        houses_count: r.houses_count,
        has_hotel: r.has_hotel,
        is_mortgaged: r.is_mortgaged,
      };
    });
    let events = [];
    try {
      const ev = await pool.query(
        'SELECT event_type, payload, created_at FROM game_events WHERE game_id = $1 ORDER BY created_at DESC LIMIT 50',
        [req.params.id]
      );
      events = ev.rows.reverse().map((r) => ({ type: r.event_type, ...r.payload, created_at: r.created_at }));
    } catch (_) {}
    res.json({
      game: { id: game.id, status: game.status, current_turn_order: game.current_turn_order, winner_id: game.winner_id, created_by: game.created_by },
      players: playersFull.rows.map((p) => ({
        id: p.id,
        user_id: p.user_id,
        username: p.username || `Бот${p.turn_order + 1}`,
        is_bot: p.is_bot,
        position: p.position,
        balance: p.balance,
        is_bankrupt: p.is_bankrupt,
        turn_order: p.turn_order,
        skin_asset_path: p.skin_asset_path || null,
      })),
      ownership,
      events,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Один ход бота (для анимации на фронте)
app.post('/api/games/:id/bot-step', authenticateJWT, async (req, res) => {
  try {
    const gameId = req.params.id;
    const game = await getGameState(gameId);
    if (!game || game.status !== 'active') return res.status(400).json({ error: 'Игра не активна' });
    const players = await pool.query('SELECT * FROM game_players WHERE game_id = $1 ORDER BY turn_order', [gameId]);
    const numPlayers = players.rows.length;
    let order = game.current_turn_order != null ? game.current_turn_order : 0;
    const current = players.rows[order];
    if (!current || !current.is_bot || current.is_bankrupt) {
      return res.json({ state: await fetchFullState(gameId), moved: false });
    }
    const d1 = Math.floor(Math.random() * 6) + 1;
    const d2 = Math.floor(Math.random() * 6) + 1;
    const s = d1 + d2;
    let pos = (current.position + s) % 40;
    let bal = current.balance;
    const botPassedGo = current.position + s >= 40;
    if (botPassedGo) {
      bal += 200;
      await addGameEvent(gameId, 'pass_go', { player_id: current.id, username: `Бот${(current.turn_order || 0) + 1}`, amount: 200 });
    }
    await pool.query('UPDATE game_players SET position = $1, balance = $2 WHERE id = $3', [pos, bal, current.id]);
    const cellRes = await pool.query('SELECT * FROM board_cells WHERE position = $1', [pos]);
    const c = cellRes.rows[0];
    if (c && PURCHASABLE_TYPES.includes(c.type)) {
      const pr = await pool.query('SELECT * FROM game_properties WHERE game_id = $1 AND property_id = $2', [gameId, c.id]);
      if (pr.rows[0] && pr.rows[0].owner_player_id == null && bal >= (c.price || 0) && Math.random() > 0.5) {
        await pool.query('UPDATE game_properties SET owner_player_id = $1 WHERE game_id = $2 AND property_id = $3', [current.id, gameId, c.id]);
        await pool.query('UPDATE game_players SET balance = balance - $1 WHERE id = $2', [c.price || 0, current.id]);
        await addGameEvent(gameId, 'buy', { player_id: current.id, username: `Бот${(current.turn_order || 0) + 1}`, amount: -(c.price || 0), cell_name: c.name });
      }
    }
    order = (order + 1) % numPlayers;
    await pool.query('UPDATE games SET current_turn_order = $1 WHERE id = $2', [order, gameId]);
    const state = await fetchFullState(gameId);
    state.game.created_by = game.created_by;
    res.json({ dice: [d1, d2], sum: s, newPosition: pos, cell: c, currentPlayerId: current.id, state });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Бросок кубиков и ход
app.post('/api/games/:id/roll', authenticateJWT, async (req, res) => {
  try {
    const gameId = req.params.id;
    const game = await getGameState(gameId);
    if (!game) return res.status(404).json({ error: 'Игра не найдена' });
    if (game.status !== 'active') return res.status(400).json({ error: 'Игра завершена' });

    const players = await pool.query(
      `SELECT gp.*, u.username FROM game_players gp
       LEFT JOIN users u ON u.id = gp.user_id
       WHERE gp.game_id = $1 ORDER BY gp.turn_order`,
      [gameId]
    );
    if (!canMakeMove(game, players, req)) {
      return res.status(403).json({ error: 'Сейчас не ваш ход' });
    }
    const numPlayers = players.rows.length;
    let currentOrder = game.current_turn_order != null ? game.current_turn_order : 0;
    const currentPlayer = players.rows[currentOrder];
    if (currentPlayer.is_bankrupt) {
      const next = (currentOrder + 1) % numPlayers;
      await pool.query('UPDATE games SET current_turn_order = $1 WHERE id = $2', [next, gameId]);
      return res.json({ nextTurn: true, state: await fetchFullState(gameId) });
    }

    const dice1 = Math.floor(Math.random() * 6) + 1;
    const dice2 = Math.floor(Math.random() * 6) + 1;
    const sum = dice1 + dice2;
    let newPos = (currentPlayer.position + sum) % 40;
    let newBalance = currentPlayer.balance;
    const passedGo = currentPlayer.position + sum >= 40;
    if (passedGo) {
      newBalance += 200;
      await addGameEvent(gameId, 'pass_go', { player_id: currentPlayer.id, username: currentPlayer.username || 'Игрок', amount: 200 });
    }

    await pool.query(
      'UPDATE game_players SET position = $1, balance = $2 WHERE id = $3',
      [newPos, newBalance, currentPlayer.id]
    );

    const cellResult = await pool.query('SELECT * FROM board_cells WHERE position = $1', [newPos]);
    let cell = cellResult.rows[0];
    let canBuy = false;
    let payRent = null;
    let drawnCard = null;

    if (cell && cell.type === 'tax' && cell.tax_amount) {
      newBalance -= cell.tax_amount;
      await pool.query('UPDATE game_players SET balance = $1 WHERE id = $2', [newBalance, currentPlayer.id]);
      await addGameEvent(gameId, 'tax', { player_id: currentPlayer.id, username: currentPlayer.username || 'Игрок', amount: cell.tax_amount, cell_name: cell.name });
    } else if (cell && (cell.type === 'chance' || cell.type === 'chest')) {
      const table = cell.type === 'chance' ? 'chance_cards' : 'chest_cards';
      const cards = await pool.query(`SELECT * FROM ${table} WHERE is_active = TRUE`);
      if (cards.rows.length > 0) {
        const card = cards.rows[Math.floor(Math.random() * cards.rows.length)];
        drawnCard = { description: card.description, action_type: card.action_type, value: card.value, deck: cell.type };
        const val = card.value || 0;
        if (card.action_type === 'receive_money') {
          await pool.query('UPDATE game_players SET balance = balance + $1 WHERE id = $2', [val, currentPlayer.id]);
          await addGameEvent(gameId, 'card', { player_id: currentPlayer.id, username: currentPlayer.username || 'Игрок', amount: val, description: card.description });
        } else if (card.action_type === 'pay_money') {
          await pool.query('UPDATE game_players SET balance = balance - $1 WHERE id = $2', [val, currentPlayer.id]);
          await addGameEvent(gameId, 'card', { player_id: currentPlayer.id, username: currentPlayer.username || 'Игрок', amount: -val, description: card.description });
        } else if (card.action_type === 'move_to_start') {
          await pool.query('UPDATE game_players SET position = 0 WHERE id = $1', [currentPlayer.id]);
          newPos = 0;
        } else if (card.action_type === 'go_to_jail') {
          await pool.query('UPDATE game_players SET position = 10 WHERE id = $1', [currentPlayer.id]);
          newPos = 10;
        } else if (card.action_type === 'move_to_property' || card.action_type === 'move_to_railroad') {
          const toPos = typeof card.value === 'number' ? card.value : 0;
          await pool.query('UPDATE game_players SET position = $1 WHERE id = $2', [toPos, currentPlayer.id]);
          newPos = toPos;
        }
        if (drawnCard && newPos !== (currentPlayer.position + (dice1 + dice2)) % 40) {
          const newCellRes = await pool.query('SELECT * FROM board_cells WHERE position = $1', [newPos]);
          if (newCellRes.rows[0]) cell = newCellRes.rows[0];
        }
      }
    } else if (PURCHASABLE_TYPES.includes(cell.type)) {
      const prop = await pool.query(
        'SELECT * FROM game_properties WHERE game_id = $1 AND property_id = $2',
        [gameId, cell.id]
      );
      const gp = prop.rows[0];
      if (gp && gp.owner_player_id == null) {
        canBuy = !currentPlayer.is_bot && currentPlayer.balance >= (cell.price || 0);
        if (currentPlayer.is_bot && currentPlayer.balance >= (cell.price || 0) && Math.random() > 0.4) {
          await pool.query('UPDATE game_properties SET owner_player_id = $1 WHERE game_id = $2 AND property_id = $3', [currentPlayer.id, gameId, cell.id]);
          await pool.query('UPDATE game_players SET balance = balance - $1 WHERE id = $2', [cell.price || 0, currentPlayer.id]);
        }
      } else if (gp && gp.owner_player_id !== currentPlayer.id) {
        const owner = players.rows.find((p) => p.id === gp.owner_player_id);
        const isMortgaged = gp.is_mortgaged === true;
        if (owner && !owner.is_bankrupt && !isMortgaged) {
          let rent = cell.rent_base || 0;
          if (cell.type === 'railroad') {
            const count = await pool.query(
              'SELECT COUNT(*) FROM game_properties WHERE game_id = $1 AND owner_player_id = $2',
              [gameId, owner.id]
            );
            rent = [0, 25, 50, 100, 200][parseInt(count.rows[0].count, 10)] || 25;
          } else if (cell.type === 'utility') {
            const utilityCount = await pool.query(
              `SELECT COUNT(*) FROM game_properties gp
               JOIN board_cells bc ON bc.id = gp.property_id AND bc.type = 'utility'
               WHERE gp.game_id = $1 AND gp.owner_player_id = $2`,
              [gameId, owner.id]
            );
            const n = parseInt(utilityCount.rows[0].count, 10) || 1;
            rent = n >= 2 ? sum * 10 : sum * 4;
          } else if (cell.type === 'property') {
            if (gp.has_hotel) rent = cell.rent_hotel ?? cell.rent_base ?? 0;
            else if (gp.houses_count >= 4) rent = cell.rent_4_house ?? cell.rent_base ?? 0;
            else if (gp.houses_count === 3) rent = cell.rent_3_house ?? cell.rent_base ?? 0;
            else if (gp.houses_count === 2) rent = cell.rent_2_house ?? cell.rent_base ?? 0;
            else if (gp.houses_count === 1) rent = cell.rent_1_house ?? cell.rent_base ?? 0;
          }
          payRent = { amount: rent, to_player_id: owner.id };
          await pool.query('UPDATE game_players SET balance = balance - $1 WHERE id = $2', [rent, currentPlayer.id]);
          await pool.query('UPDATE game_players SET balance = balance + $1 WHERE id = $2', [rent, owner.id]);
          await addGameEvent(gameId, 'rent', {
            from_player_id: currentPlayer.id,
            from_username: currentPlayer.username || 'Игрок',
            to_player_id: owner.id,
            to_username: owner.username || 'Игрок',
            amount: rent,
            cell_name: cell.name,
          });
        }
      }
    }

    // Для человека не переключаем ход сразу — он может купить; для бота уже купили выше и переключим ниже
    const state = await fetchFullState(gameId);
    const advanceAndRunBots = async () => {
      let order = (currentOrder + 1) % numPlayers;
      await pool.query('UPDATE games SET current_turn_order = $1 WHERE id = $2', [order, gameId]);
      let nextPlayer = players.rows[order];
      while (nextPlayer && nextPlayer.is_bot && !nextPlayer.is_bankrupt) {
        const d1 = Math.floor(Math.random() * 6) + 1;
        const d2 = Math.floor(Math.random() * 6) + 1;
        const s = d1 + d2;
        let pos = (nextPlayer.position + s) % 40;
        let bal = nextPlayer.balance;
        if (pos <= nextPlayer.position && nextPlayer.position !== 0) bal += 200;
        await pool.query('UPDATE game_players SET position = $1, balance = $2 WHERE id = $3', [pos, bal, nextPlayer.id]);
        const cellRes = await pool.query('SELECT * FROM board_cells WHERE position = $1', [pos]);
        const c = cellRes.rows[0];
        if (c && PURCHASABLE_TYPES.includes(c.type)) {
          const pr = await pool.query('SELECT * FROM game_properties WHERE game_id = $1 AND property_id = $2', [gameId, c.id]);
          if (pr.rows[0] && pr.rows[0].owner_player_id == null && bal >= (c.price || 0) && Math.random() > 0.5) {
            await pool.query('UPDATE game_properties SET owner_player_id = $1 WHERE game_id = $2 AND property_id = $3', [nextPlayer.id, gameId, c.id]);
            await pool.query('UPDATE game_players SET balance = balance - $1 WHERE id = $2', [c.price || 0, nextPlayer.id]);
          }
        }
        order = (order + 1) % numPlayers;
        await pool.query('UPDATE games SET current_turn_order = $1 WHERE id = $2', [order, gameId]);
        const allPl = await pool.query('SELECT * FROM game_players WHERE game_id = $1 ORDER BY turn_order', [gameId]);
        nextPlayer = allPl.rows[order];
      }
    };

    if (currentPlayer.is_bot) {
      await advanceAndRunBots();
      const finalState = await fetchFullState(gameId);
      return res.json({ dice: [dice1, dice2], sum, newPosition: newPos, cell, payRent, currentPlayerId: currentPlayer.id, nextTurn: true, state: finalState });
    }

    const stateForClient = await fetchFullState(gameId);
    stateForClient.game.created_by = game.created_by;
    res.json({
      dice: [dice1, dice2],
      sum,
      newPosition: newPos,
      cell,
      canBuy,
      payRent,
      drawnCard,
      currentPlayerId: currentPlayer.id,
      nextTurn: false,
      state: stateForClient,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

// Завершить ход (после покупки или отказа); не запускает ботов — фронт вызывает bot-step с анимацией
app.post('/api/games/:id/end-turn', authenticateJWT, async (req, res) => {
  try {
    const gameId = req.params.id;
    const game = await getGameState(gameId);
    if (!game || game.status !== 'active') return res.status(400).json({ error: 'Игра не активна' });
    const players = await pool.query('SELECT * FROM game_players WHERE game_id = $1 ORDER BY turn_order', [gameId]);
    if (!canMakeMove(game, players, req)) return res.status(403).json({ error: 'Не ваш ход' });
    const numPlayers = players.rows.length;
    let order = (game.current_turn_order + 1) % numPlayers;
    await pool.query('UPDATE games SET current_turn_order = $1 WHERE id = $2', [order, gameId]);
    const state = await fetchFullState(gameId);
    state.game.created_by = game.created_by;
    res.json(state);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

async function fetchFullState(gameId) {
  const game = await getGameState(gameId);
  const players = await pool.query(
    `SELECT gp.id, gp.user_id, gp.is_bot, gp.position, gp.balance, gp.is_bankrupt, gp.turn_order, u.username, si_skin.asset_path AS skin_asset_path
     FROM game_players gp
     LEFT JOIN users u ON u.id = gp.user_id
     LEFT JOIN user_stats us ON us.user_id = gp.user_id
     LEFT JOIN shop_items si_skin ON si_skin.id = us.equipped_skin_id
     WHERE gp.game_id = $1 ORDER BY gp.turn_order`,
    [gameId]
  );
  const props = await pool.query('SELECT * FROM game_properties WHERE game_id = $1', [gameId]);
  const ownership = {};
  props.rows.forEach((r) => {
    ownership[r.property_id] = { owner_player_id: r.owner_player_id, houses_count: r.houses_count, has_hotel: r.has_hotel, is_mortgaged: r.is_mortgaged };
  });
  let events = [];
  try {
    const ev = await pool.query(
      'SELECT event_type, payload, created_at FROM game_events WHERE game_id = $1 ORDER BY created_at DESC LIMIT 50',
      [gameId]
    );
    events = ev.rows.reverse().map((r) => ({ type: r.event_type, ...r.payload, created_at: r.created_at }));
  } catch (_) {}
  return {
    game: { id: game.id, status: game.status, current_turn_order: game.current_turn_order, winner_id: game.winner_id, created_by: game.created_by },
    players: players.rows.map((p) => ({
      id: p.id,
      user_id: p.user_id,
      username: p.username || `Бот${p.turn_order + 1}`,
      is_bot: p.is_bot,
      position: p.position,
      balance: p.balance,
      is_bankrupt: p.is_bankrupt,
      turn_order: p.turn_order,
      skin_asset_path: p.skin_asset_path || null,
    })),
    ownership,
    events,
  };
}

app.post('/api/games/:id/buy', authenticateJWT, async (req, res) => {
  try {
    const gameId = req.params.id;
    const game = await getGameState(gameId);
    if (!game || game.status !== 'active') return res.status(400).json({ error: 'Игра не активна' });
    const players = await pool.query('SELECT * FROM game_players WHERE game_id = $1 ORDER BY turn_order', [gameId]);
    if (!canMakeMove(game, players, req)) return res.status(403).json({ error: 'Не ваш ход' });
    const current = players.rows[game.current_turn_order];

    const { position } = req.body;
    const cellResult = await pool.query('SELECT * FROM board_cells WHERE position = $1', [position]);
    const cell = cellResult.rows[0];
    if (!cell || !PURCHASABLE_TYPES.includes(cell.type)) {
      return res.status(400).json({ error: 'Нельзя купить эту клетку' });
    }
    const prop = await pool.query(
      'SELECT * FROM game_properties WHERE game_id = $1 AND property_id = $2',
      [gameId, cell.id]
    );
    const gp = prop.rows[0];
    if (!gp || gp.owner_player_id != null) {
      return res.status(400).json({ error: 'Уже куплено' });
    }
    const price = cell.price || 0;
    if (current.balance < price) return res.status(400).json({ error: 'Недостаточно средств' });

    await pool.query('UPDATE game_properties SET owner_player_id = $1 WHERE game_id = $2 AND property_id = $3', [current.id, gameId, cell.id]);
    await pool.query('UPDATE game_players SET balance = balance - $1 WHERE id = $2', [price, current.id]);
    const currentUsername = (await pool.query('SELECT username FROM users WHERE id = $1', [current.user_id])).rows[0]?.username || 'Игрок';
    await addGameEvent(gameId, 'buy', {
      player_id: current.id,
      username: currentUsername,
      amount: -price,
      cell_name: cell.name,
    });

    const state = await fetchFullState(gameId);
    state.game.created_by = game.created_by;
    res.json(state);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Продать участок (обратно в банк, половина цены)
app.post('/api/games/:id/sell', authenticateJWT, async (req, res) => {
  try {
    const gameId = req.params.id;
    const game = await getGameState(gameId);
    if (!game || game.status !== 'active') return res.status(400).json({ error: 'Игра не активна' });
    const players = await pool.query('SELECT * FROM game_players WHERE game_id = $1 ORDER BY turn_order', [gameId]);
    if (!canMakeMove(game, players, req)) return res.status(403).json({ error: 'Не ваш ход' });
    const current = players.rows[game.current_turn_order];
    const { position } = req.body;
    const cellResult = await pool.query('SELECT * FROM board_cells WHERE position = $1', [position]);
    const cell = cellResult.rows[0];
    if (!cell || !PURCHASABLE_TYPES.includes(cell.type)) return res.status(400).json({ error: 'Нельзя продать эту клетку' });
    const prop = await pool.query('SELECT * FROM game_properties WHERE game_id = $1 AND property_id = $2', [gameId, cell.id]);
    const gp = prop.rows[0];
    if (!gp || gp.owner_player_id !== current.id) return res.status(400).json({ error: 'Участок вам не принадлежит' });
    const refund = Math.floor((cell.price || 0) / 2);
    await pool.query('UPDATE game_properties SET owner_player_id = NULL WHERE game_id = $1 AND property_id = $2', [gameId, cell.id]);
    await pool.query('UPDATE game_players SET balance = balance + $1 WHERE id = $2', [refund, current.id]);
    const currentUsername = (await pool.query('SELECT username FROM users WHERE id = $1', [current.user_id])).rows[0]?.username || 'Игрок';
    await addGameEvent(gameId, 'sell', {
      player_id: current.id,
      username: currentUsername,
      amount: refund,
      cell_name: cell.name,
    });
    const state = await fetchFullState(gameId);
    state.game.created_by = game.created_by;
    res.json(state);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Чат
app.get('/api/games/:id/chat', authenticateJWT, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT cm.id, cm.message, cm.created_at, gp.id as player_id, u.username
       FROM chat_messages cm
       JOIN game_players gp ON gp.id = cm.player_id
       LEFT JOIN users u ON u.id = gp.user_id
       WHERE cm.game_id = $1
       ORDER BY cm.created_at ASC`,
      [req.params.id]
    );
    res.json(r.rows.map((row) => ({
      id: row.id,
      message: row.message,
      created_at: row.created_at,
      player_id: row.player_id,
      username: row.username || `Игрок${row.player_id}`,
    })));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Покупка в магазине (за shop_balance)
app.post('/api/shop/buy', authenticateJWT, async (req, res) => {
  try {
    const { item_id } = req.body;
    if (!item_id) return res.status(400).json({ error: 'Укажите item_id' });
    const userId = getUserId(req);
    const alreadyOwned = await pool.query('SELECT 1 FROM user_inventory WHERE user_id = $1 AND item_id = $2', [userId, item_id]);
    if (alreadyOwned.rows.length > 0) return res.status(400).json({ error: 'Уже куплено' });
    const item = await pool.query('SELECT * FROM shop_items WHERE id = $1 AND is_active = TRUE', [item_id]);
    if (item.rows.length === 0) return res.status(404).json({ error: 'Товар не найден' });
    const row = item.rows[0];
    const stats = await pool.query('SELECT COALESCE(shop_balance, 500) AS shop_balance FROM user_stats WHERE user_id = $1', [userId]);
    const balance = stats.rows[0]?.shop_balance ?? 500;
    if (balance < row.price) return res.status(400).json({ error: 'Недостаточно средств' });
    await pool.query('UPDATE user_stats SET shop_balance = COALESCE(shop_balance, 500) - $1 WHERE user_id = $2', [row.price, userId]);
    await pool.query('INSERT INTO user_inventory (user_id, item_id) VALUES ($1, $2)', [userId, item_id]);
    const newStats = await pool.query('SELECT games_played, games_won, total_money_earned, COALESCE(shop_balance, 0) AS shop_balance FROM user_stats WHERE user_id = $1', [getUserId(req)]);
    res.json({ item: row, shop_balance: newStats.rows[0]?.shop_balance ?? 0 });
  } catch (err) {
    if (err.code === '42P01') res.status(500).json({ error: 'Колонка shop_balance не найдена. Выполните db_migration_friends.sql' });
    else res.status(500).json({ error: err.message });
  }
});

app.get('/api/me/inventory', authenticateJWT, async (req, res) => {
  try {
    const r = await pool.query(
      'SELECT si.id, si.name, si.type, si.price, si.asset_path FROM user_inventory ui JOIN shop_items si ON si.id = ui.item_id WHERE ui.user_id = $1',
      [getUserId(req)]
    );
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/me/equip', authenticateJWT, async (req, res) => {
  try {
    const { item_id: itemId } = req.body;
    if (!itemId) return res.status(400).json({ error: 'Укажите item_id' });
    const userId = getUserId(req);
    const owned = await pool.query('SELECT 1 FROM user_inventory WHERE user_id = $1 AND item_id = $2', [userId, itemId]);
    if (owned.rows.length === 0) return res.status(400).json({ error: 'У вас нет этого предмета' });
    const item = await pool.query('SELECT id, type, name, asset_path FROM shop_items WHERE id = $1', [itemId]);
    if (item.rows.length === 0) return res.status(404).json({ error: 'Товар не найден' });
    const itemType = (item.rows[0].type || '').toLowerCase();
    if (itemType === 'theme') {
      await pool.query('UPDATE user_stats SET equipped_board_theme_id = $1 WHERE user_id = $2', [itemId, userId]);
      res.json({ equipped_theme: item.rows[0], equipped_skin: null, equipped_avatar: null });
    } else if (itemType === 'skin') {
      try {
        await pool.query('UPDATE user_stats SET equipped_skin_id = $1 WHERE user_id = $2', [itemId, userId]);
      } catch (e) {
        if (e.code === '42703') return res.status(500).json({ error: 'Выполните миграцию (equipped_skin_id)' });
        throw e;
      }
      res.json({ equipped_theme: null, equipped_skin: item.rows[0], equipped_avatar: null });
    } else if (itemType === 'avatar') {
      try {
        await pool.query('UPDATE user_stats SET equipped_avatar_id = $1 WHERE user_id = $2', [itemId, userId]);
      } catch (e) {
        if (e.code === '42703') return res.status(500).json({ error: 'Выполните миграцию (equipped_avatar_id)' });
        throw e;
      }
      res.json({ equipped_theme: null, equipped_skin: null, equipped_avatar: item.rows[0] });
    } else {
      return res.status(400).json({ error: 'Можно применить только тему, скин или аватар' });
    }
  } catch (err) {
    if (err.code === '42703') res.status(500).json({ error: 'Выполните миграцию' });
    else res.status(500).json({ error: err.message });
  }
});

app.post('/api/games/:id/chat', authenticateJWT, async (req, res) => {
  try {
    const { message } = req.body;
    if (!message || !message.trim()) return res.status(400).json({ error: 'Текст сообщения пуст' });
    const gameId = req.params.id;
    const players = await pool.query(
      'SELECT id, user_id FROM game_players WHERE game_id = $1',
      [gameId]
    );
    const me = players.rows.find((p) => p.user_id === getUserId(req));
    if (!me) return res.status(403).json({ error: 'Вы не участник этой игры' });

    const ins = await pool.query(
      'INSERT INTO chat_messages (game_id, player_id, message) VALUES ($1, $2, $3) RETURNING id, message, created_at',
      [gameId, me.id, message.trim().slice(0, 500)]
    );
    const row = ins.rows[0];
    const usernameResult = await pool.query('SELECT username FROM users WHERE id = $1', [getUserId(req)]);
    res.status(201).json({
      id: row.id,
      message: row.message,
      created_at: row.created_at,
      username: usernameResult.rows[0]?.username || 'Вы',
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------- Админ: пользователи и магазин ----------
app.get('/api/admin/users', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT u.id, u.username, u.email, u.role_id, r.name AS role_name, u.is_blocked, u.created_at,
              COALESCE(us.shop_balance, 500) AS shop_balance, us.games_played, us.games_won
       FROM users u
       LEFT JOIN roles r ON r.id = u.role_id
       LEFT JOIN user_stats us ON us.user_id = u.id
       ORDER BY u.created_at DESC`
    );
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/users', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const { username, email, password, role = 'USER' } = req.body;
    if (!username || !email || !password) return res.status(400).json({ error: 'Укажите username, email и пароль' });
    const roleRow = await pool.query("SELECT id FROM roles WHERE UPPER(name) = $1 LIMIT 1", [String(role).toUpperCase()]);
    const roleId = roleRow.rows[0]?.id || 1;
    const exists = await pool.query('SELECT id FROM users WHERE email = $1 OR username = $2', [email, username]);
    if (exists.rows.length > 0) return res.status(400).json({ error: 'Пользователь с таким email или именем уже существует' });
    const hash = await bcrypt.hash(password, 10);
    const ins = await pool.query(
      'INSERT INTO users (username, email, password_hash, role_id) VALUES ($1, $2, $3, $4) RETURNING id, username, email, role_id',
      [username.trim(), email.trim(), hash, roleId]
    );
    const user = ins.rows[0];
    await pool.query('INSERT INTO user_stats (user_id, shop_balance) VALUES ($1, 500)', [user.id]);
    res.status(201).json(user);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin/users/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const { username, email, role } = req.body;
    const updates = [];
    const values = [];
    let i = 1;
    if (username != null) { updates.push(`username = $${i++}`); values.push(username.trim()); }
    if (email != null) { updates.push(`email = $${i++}`); values.push(email.trim()); }
    if (role != null) {
      const roleRow = await pool.query("SELECT id FROM roles WHERE UPPER(name) = $1 LIMIT 1", [String(role).toUpperCase()]);
      updates.push(`role_id = $${i++}`); values.push(roleRow.rows[0]?.id || 1);
    }
    if (updates.length === 0) return res.status(400).json({ error: 'Нечего обновлять' });
    values.push(req.params.id);
    await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = $${i}`, values);
    const r = await pool.query('SELECT u.id, u.username, u.email, u.role_id, r.name AS role_name FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = $1', [req.params.id]);
    res.json(r.rows[0] || {});
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Такой email или имя уже заняты' });
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/admin/users/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    if (req.params.id === req.user?.id) return res.status(400).json({ error: 'Нельзя удалить самого себя' });
    const r = await pool.query('DELETE FROM users WHERE id = $1 RETURNING id', [req.params.id]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'Пользователь не найден' });
    res.status(204).send();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin/users/:id/balance', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const { shop_balance } = req.body;
    if (shop_balance == null || shop_balance < 0) return res.status(400).json({ error: 'Укажите shop_balance (число ≥ 0)' });
    await pool.query(
      'INSERT INTO user_stats (user_id, shop_balance) VALUES ($1, $2) ON CONFLICT (user_id) DO UPDATE SET shop_balance = $2',
      [req.params.id, Math.max(0, parseInt(shop_balance, 10))]
    );
    const r = await pool.query('SELECT COALESCE(shop_balance, 500) AS shop_balance FROM user_stats WHERE user_id = $1', [req.params.id]);
    res.json({ shop_balance: r.rows[0]?.shop_balance ?? 500 });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/shop-items', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM shop_items ORDER BY id');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/shop-items', authenticateJWT, requireAdmin, upload.single('image'), async (req, res) => {
  try {
    const name = (req.body.name || '').trim();
    const type = ((req.body.type || 'theme').toLowerCase() === 'skin' ? 'skin' : (req.body.type || '').toLowerCase() === 'avatar' ? 'avatar' : 'theme');
    const price = Math.max(0, parseInt(req.body.price, 10) || 0);
    if (!name) return res.status(400).json({ error: 'Укажите название' });
    const dirName = type === 'skin' ? 'skins' : type === 'avatar' ? 'avatars' : 'themes';
    const dir = path.join(sourseDir, dirName);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    let asset_path = null;
    if (req.file && req.file.buffer) {
      const ext = (req.file.originalname && path.extname(req.file.originalname)) || '.png';
      const filename = `${Date.now()}-${Math.random().toString(36).slice(2)}${ext}`;
      asset_path = `${dirName}/${filename}`;
      fs.writeFileSync(path.join(dir, filename), req.file.buffer);
    }
    const ins = await pool.query(
      'INSERT INTO shop_items (name, type, price, asset_path) VALUES ($1, $2, $3, $4) RETURNING *',
      [name, type, price, asset_path]
    );
    res.status(201).json(ins.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin/shop-items/:id', authenticateJWT, requireAdmin, upload.single('image'), async (req, res) => {
  try {
    const id = req.params.id;
    const row = await pool.query('SELECT * FROM shop_items WHERE id = $1', [id]);
    if (row.rows.length === 0) return res.status(404).json({ error: 'Товар не найден' });
    const current = row.rows[0];
    let name = req.body.name != null ? String(req.body.name).trim() : current.name;
    let type = req.body.type != null ? (String(req.body.type).toLowerCase() === 'skin' ? 'skin' : String(req.body.type).toLowerCase() === 'avatar' ? 'avatar' : 'theme') : current.type;
    let price = req.body.price != null ? Math.max(0, parseInt(req.body.price, 10) || 0) : current.price;
    let asset_path = current.asset_path;
    if (req.file && req.file.buffer) {
      const dirName = type === 'skin' ? 'skins' : type === 'avatar' ? 'avatars' : 'themes';
      const dir = path.join(sourseDir, dirName);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const ext = (req.file.originalname && path.extname(req.file.originalname)) || '.png';
      const filename = `${Date.now()}-${Math.random().toString(36).slice(2)}${ext}`;
      asset_path = `${dirName}/${filename}`;
      fs.writeFileSync(path.join(dir, filename), req.file.buffer);
    }
    await pool.query('UPDATE shop_items SET name = $1, type = $2, price = $3, asset_path = COALESCE($4, asset_path) WHERE id = $5', [name, type, price, asset_path || current.asset_path, id]);
    const updated = await pool.query('SELECT * FROM shop_items WHERE id = $1', [id]);
    res.json(updated.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/admin/shop-items/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query('DELETE FROM shop_items WHERE id = $1 RETURNING id', [req.params.id]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'Товар не найден' });
    res.status(204).send();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------- Админ: игровое поле (клетки, шанс, казна) ----------
const cellTypes = ['start', 'property', 'railroad', 'utility', 'tax', 'chance', 'chest', 'jail', 'go_to_jail', 'free_parking'];
const cardActionTypes = ['receive_money', 'pay_money', 'move_to_start', 'go_to_jail', 'move_to_property', 'move_to_railroad', 'get_out_of_jail', 'pay_per_house_hotel', 'pay_each_player', 'receive_from_each_player', 'move_backward', 'skip_turn', 'move_to_property_double_rent'];

function parseIntOrNull(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = parseInt(v, 10);
  return Number.isNaN(n) ? null : n;
}

app.get('/api/admin/board-cells', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM board_cells ORDER BY position');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/board-cells', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const { position, type, name, price, rent_base, rent_1_house, rent_2_house, rent_3_house, rent_4_house, rent_hotel, house_price, color_group, tax_amount } = req.body;
    const pos = parseIntOrNull(position);
    if (pos === null || pos < 0 || pos > 39) return res.status(400).json({ error: 'position 0-39 обязателен' });
    const t = (type || 'property').toLowerCase();
    if (!cellTypes.includes(t)) return res.status(400).json({ error: 'Недопустимый тип клетки' });
    const nm = (name || '').trim();
    if (!nm) return res.status(400).json({ error: 'Укажите название' });
    const ins = await pool.query(
      `INSERT INTO board_cells (position, type, name, price, rent_base, rent_1_house, rent_2_house, rent_3_house, rent_4_house, rent_hotel, house_price, color_group, tax_amount)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING *`,
      [pos, t, nm, parseIntOrNull(price), parseIntOrNull(rent_base), parseIntOrNull(rent_1_house), parseIntOrNull(rent_2_house), parseIntOrNull(rent_3_house), parseIntOrNull(rent_4_house), parseIntOrNull(rent_hotel), parseIntOrNull(house_price), color_group || null, parseIntOrNull(tax_amount)]
    );
    res.status(201).json(ins.rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Клетка на этой позиции уже есть' });
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin/board-cells/reorder', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const order = req.body.order;
    if (!Array.isArray(order) || order.length === 0) return res.status(400).json({ error: 'Укажите order — массив id клеток в нужном порядке' });
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('UPDATE board_cells SET position = position + 100');
      for (let pos = 0; pos < order.length && pos < 40; pos++) {
        await client.query('UPDATE board_cells SET position = $1 WHERE id = $2', [pos, order[pos]]);
      }
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
    const r = await pool.query('SELECT * FROM board_cells ORDER BY position');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin/board-cells/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const id = req.params.id;
    const row = await pool.query('SELECT * FROM board_cells WHERE id = $1', [id]);
    if (row.rows.length === 0) return res.status(404).json({ error: 'Клетка не найдена' });
    const cur = row.rows[0];
    const position = req.body.position !== undefined ? parseIntOrNull(req.body.position) : cur.position;
    const type = (req.body.type != null ? req.body.type : cur.type).toString().toLowerCase();
    if (!cellTypes.includes(type)) return res.status(400).json({ error: 'Недопустимый тип' });
    const name = (req.body.name != null ? req.body.name : cur.name).toString().trim();
    if (!name) return res.status(400).json({ error: 'Укажите название' });
    const price = req.body.price !== undefined ? parseIntOrNull(req.body.price) : cur.price;
    const rent_base = req.body.rent_base !== undefined ? parseIntOrNull(req.body.rent_base) : cur.rent_base;
    const rent_1_house = req.body.rent_1_house !== undefined ? parseIntOrNull(req.body.rent_1_house) : cur.rent_1_house;
    const rent_2_house = req.body.rent_2_house !== undefined ? parseIntOrNull(req.body.rent_2_house) : cur.rent_2_house;
    const rent_3_house = req.body.rent_3_house !== undefined ? parseIntOrNull(req.body.rent_3_house) : cur.rent_3_house;
    const rent_4_house = req.body.rent_4_house !== undefined ? parseIntOrNull(req.body.rent_4_house) : cur.rent_4_house;
    const rent_hotel = req.body.rent_hotel !== undefined ? parseIntOrNull(req.body.rent_hotel) : cur.rent_hotel;
    const house_price = req.body.house_price !== undefined ? parseIntOrNull(req.body.house_price) : cur.house_price;
    const color_group = req.body.color_group !== undefined ? (req.body.color_group || null) : cur.color_group;
    const tax_amount = req.body.tax_amount !== undefined ? parseIntOrNull(req.body.tax_amount) : cur.tax_amount;
    if (position !== null && (position < 0 || position > 39)) return res.status(400).json({ error: 'position 0-39' });
    await pool.query(
      `UPDATE board_cells SET position = COALESCE($1, position), type = $2, name = $3, price = $4, rent_base = $5, rent_1_house = $6, rent_2_house = $7, rent_3_house = $8, rent_4_house = $9, rent_hotel = $10, house_price = $11, color_group = $12, tax_amount = $13 WHERE id = $14`,
      [position, type, name, price, rent_base, rent_1_house, rent_2_house, rent_3_house, rent_4_house, rent_hotel, house_price, color_group, tax_amount, id]
    );
    const updated = await pool.query('SELECT * FROM board_cells WHERE id = $1', [id]);
    res.json(updated.rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Позиция уже занята' });
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/admin/board-cells/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query('DELETE FROM board_cells WHERE id = $1 RETURNING id', [req.params.id]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'Клетка не найдена' });
    res.status(204).send();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/chance-cards', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM chance_cards ORDER BY id');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/chance-cards', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const { description, action_type, value, is_active } = req.body;
    const desc = (description || '').trim();
    if (!desc) return res.status(400).json({ error: 'Укажите описание' });
    const at = (action_type || 'receive_money').toString().toLowerCase();
    const val = parseIntOrNull(value);
    const ins = await pool.query(
      'INSERT INTO chance_cards (description, action_type, value, is_active) VALUES ($1, $2, $3, $4) RETURNING *',
      [desc, at, val, is_active !== false]
    );
    res.status(201).json(ins.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin/chance-cards/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const { description, action_type, value, is_active } = req.body;
    const r = await pool.query('SELECT * FROM chance_cards WHERE id = $1', [req.params.id]);
    if (r.rows.length === 0) return res.status(404).json({ error: 'Карточка не найдена' });
    const cur = r.rows[0];
    const desc = description !== undefined ? String(description).trim() : cur.description;
    if (!desc) return res.status(400).json({ error: 'Укажите описание' });
    const at = action_type !== undefined ? String(action_type).toLowerCase() : cur.action_type;
    const val = value !== undefined ? parseIntOrNull(value) : cur.value;
    const active = is_active !== undefined ? !!is_active : cur.is_active;
    await pool.query('UPDATE chance_cards SET description = $1, action_type = $2, value = $3, is_active = $4 WHERE id = $5', [desc, at, val, active, req.params.id]);
    const updated = await pool.query('SELECT * FROM chance_cards WHERE id = $1', [req.params.id]);
    res.json(updated.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/admin/chance-cards/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query('DELETE FROM chance_cards WHERE id = $1 RETURNING id', [req.params.id]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'Карточка не найдена' });
    res.status(204).send();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/chest-cards', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM chest_cards ORDER BY id');
    res.json(r.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/chest-cards', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const { description, action_type, value, is_active } = req.body;
    const desc = (description || '').trim();
    if (!desc) return res.status(400).json({ error: 'Укажите описание' });
    const at = (action_type || 'receive_money').toString().toLowerCase();
    const val = parseIntOrNull(value);
    const ins = await pool.query(
      'INSERT INTO chest_cards (description, action_type, value, is_active) VALUES ($1, $2, $3, $4) RETURNING *',
      [desc, at, val, is_active !== false]
    );
    res.status(201).json(ins.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/admin/chest-cards/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const { description, action_type, value, is_active } = req.body;
    const r = await pool.query('SELECT * FROM chest_cards WHERE id = $1', [req.params.id]);
    if (r.rows.length === 0) return res.status(404).json({ error: 'Карточка не найдена' });
    const cur = r.rows[0];
    const desc = description !== undefined ? String(description).trim() : cur.description;
    if (!desc) return res.status(400).json({ error: 'Укажите описание' });
    const at = action_type !== undefined ? String(action_type).toLowerCase() : cur.action_type;
    const val = value !== undefined ? parseIntOrNull(value) : cur.value;
    const active = is_active !== undefined ? !!is_active : cur.is_active;
    await pool.query('UPDATE chest_cards SET description = $1, action_type = $2, value = $3, is_active = $4 WHERE id = $5', [desc, at, val, active, req.params.id]);
    const updated = await pool.query('SELECT * FROM chest_cards WHERE id = $1', [req.params.id]);
    res.json(updated.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/admin/chest-cards/:id', authenticateJWT, requireAdmin, async (req, res) => {
  try {
    const r = await pool.query('DELETE FROM chest_cards WHERE id = $1 RETURNING id', [req.params.id]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'Карточка не найдена' });
    res.status(204).send();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/card-action-types', (req, res) => {
  res.json({ chance: cardActionTypes, chest: cardActionTypes });
});

app.listen(port, '0.0.0.0', () => {
  console.log(`Server running at http://localhost:${port} (also on network: use your PC IP and port ${port} for mobile)`);
});
