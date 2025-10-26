// src/index.ts
import { Hono } from 'hono';
import { sign, verify } from 'hono/jwt';   // <-- sign helper
import bcrypt from 'bcryptjs';

type Variables = {
  userId: number;          // <-- tell Hono about our variable
};

type Env = {
  DB: D1Database;
  JWT_SECRET: string;
};

const app = new Hono<{ Bindings: Env; Variables: Variables }>();

// ---------------------------------------------------------------------
//  AUTH MIDDLEWARE (MANUAL VERIFICATION)
// ---------------------------------------------------------------------
app.use(
  '/books/*',
  async (c, next) => {
    // Manually verify JWT using hono/jwt
    const authHeader = c.req.header('Authorization');
    if (!authHeader?.startsWith('Bearer ')) {
      return c.json({ error: 'Missing token' }, 401);
    }

    const token = authHeader.split(' ')[1];
    try {
      const payload = await verify(token, c.env.JWT_SECRET);
      c.set('userId', payload.userId as number);
      await next();
    } catch (err) {
      return c.json({ error: 'Invalid token' }, 401);
    }
  }
);

// ---------------------------------------------------------------------
//  REGISTER
// ---------------------------------------------------------------------
app.post('/register', async (c) => {
  const { email, password } = await c.req.json();
  if (!email || !password) return c.json({ error: 'Missing fields' }, 400);

  const hash = await bcrypt.hash(password, 10);
  try {
    await c.env.DB.prepare(
      'INSERT INTO users (email, password_hash) VALUES (?, ?)'
    )
      .bind(email, hash)
      .run();
    return c.json({ message: 'User registered' }, 201);
  } catch (e: any) {
    if (e.message?.includes('UNIQUE')) {
      return c.json({ error: 'Email already exists' }, 409);
    }
    throw e;
  }
});

// ---------------------------------------------------------------------
//  LOGIN
// ---------------------------------------------------------------------
app.post('/login', async (c) => {
  const { email, password } = await c.req.json();
  const { results } = await c.env.DB.prepare(
    'SELECT * FROM users WHERE email = ?'
  )
    .bind(email)
    .all();

  if (!results.length) return c.json({ error: 'User not found' }, 404);

  const user = results[0] as any;
  const match = await bcrypt.compare(password, user.password_hash);
  if (!match) return c.json({ error: 'Invalid password' }, 401);

  // <-- use hono/jwt sign helper
  const token = await sign(
    { userId: user.id, exp: Math.floor(Date.now() / 1000) + 3600 },
    c.env.JWT_SECRET
  );

  return c.json({ token });
});

// ---------------------------------------------------------------------
//  GET ALL BOOKS (protected)
// ---------------------------------------------------------------------
app.get('/books', async (c) => {
  const userId = c.get('userId');               // <-- type-safe
  const { results } = await c.env.DB.prepare(
    'SELECT * FROM books WHERE user_id = ?'
  )
    .bind(userId)
    .all();
  return c.json(results);
});

// ---------------------------------------------------------------------
//  CREATE BOOK (with base64 image)
// ---------------------------------------------------------------------
app.post('/books', async (c) => {
  const userId = c.get('userId');
  const form = await c.req.formData();
  const title = form.get('title') as string;
  const author = form.get('author') as string;
  const description = form.get('description') as string | null;
  const coverFile = form.get('cover') as File | null;

  if (!title || !author) return c.json({ error: 'Missing fields' }, 400);

  let coverBase64: string | null = null;
  if (coverFile) {
    const buffer = await coverFile.arrayBuffer();
    const base64 = btoa(String.fromCharCode(...new Uint8Array(buffer)));
    coverBase64 = `data:${coverFile.type};base64,${base64}`;
  }

  await c.env.DB.prepare(
    `INSERT INTO books (user_id, title, author, description, cover_base64)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(userId, title, author, description, coverBase64)
    .run();

  return c.json({ message: 'Book added' }, 201);
});

// ---------------------------------------------------------------------
//  UPDATE BOOK
// ---------------------------------------------------------------------
app.put('/books/:id', async (c) => {
  const userId = c.get('userId');
  const id = Number(c.req.param('id'));
  const { title, author, description } = await c.req.json();

  const { results } = await c.env.DB.prepare(
    'SELECT id FROM books WHERE id = ? AND user_id = ?'
  )
    .bind(id, userId)
    .all();

  if (!results.length) return c.json({ error: 'Not found' }, 404);

  await c.env.DB.prepare(
    'UPDATE books SET title = ?, author = ?, description = ? WHERE id = ?'
  )
    .bind(title, author, description, id)
    .run();

  return c.json({ message: 'Book updated' });
});

// ---------------------------------------------------------------------
//  DELETE BOOK
// ---------------------------------------------------------------------
app.delete('/books/:id', async (c) => {
  const userId = c.get('userId');
  const id = Number(c.req.param('id'));

  const { results } = await c.env.DB.prepare(
    'SELECT id FROM books WHERE id = ? AND user_id = ?'
  )
    .bind(id, userId)
    .all();

  if (!results.length) return c.json({ error: 'Not found' }, 404);

  await c.env.DB.prepare('DELETE FROM books WHERE id = ?').bind(id).run();
  return c.json({ message: 'Book deleted' });
});

export default app;