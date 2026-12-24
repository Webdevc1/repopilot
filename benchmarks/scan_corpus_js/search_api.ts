import express, { Request, Response } from 'express';
import knex from 'knex';
import { PrismaClient } from '@prisma/client';

const db = knex({ client: 'pg' });
const prisma = new PrismaClient();
const api = express.Router();

api.get('/products', async (req: Request, res: Response) => {
  const sort = req.query.sort as string;
  const rows = await db.raw(`SELECT * FROM products ORDER BY ${sort}`);  // expect: CWE-89
  res.json(rows);
});

api.get('/products/:id', async (req: Request, res: Response) => {
  const row = await db('products').where({ id: req.params.id }).first();
  res.json(row);
});

api.get('/orders', async (req: Request, res: Response) => {
  const status = String(req.query.status);
  const orders = await prisma.$queryRawUnsafe(`SELECT * FROM orders WHERE status = '${status}'`);  // expect: CWE-89
  const mine = await prisma.$queryRaw`SELECT * FROM orders WHERE owner = ${req.query.owner}`;
  res.json({ orders, mine });
});

export default api;
