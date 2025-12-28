import logger from '#config/logger.js';
import bcrypt from 'bcrypt';
import { db } from '#config/database.js';
import { users } from '#models/user.model.js';
import { eq } from 'drizzle-orm';

export const hashPassword = async password => {
  try {
    return await bcrypt.hash(password, 10);
  } catch (e) {
    logger.error(`Error hashing the pasword: ${e}`);
    throw new Error('Error hashing');
  }
};

export const createUser = async ({ name, email, password, role = 'user' }) => {
  try {
    const existingUser = await db
      .select()
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (existingUser.length > 0)
      throw new Error('User with this email already exists');

    const pasword_hash = await hashPassword(password);

    const [newUser] = await db
      .insert(users)
      .values({ name, email, password: pasword_hash, role })
      .returning({
        id: users.id,
        name: users.name,
        email: users.email,
        role: users.role,
        created_at: users.created_at,
      });

    logger.info(`User ${newUser.email} created successfully`);
    return newUser;
  } catch (e) {
    logger.error(`Error creating the user: ${e}`);
    throw e;
  }
};

export const findUserByEmail = async email => {
  try {
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    return rows.length > 0 ? rows[0] : null;
  } catch (e) {
    logger.error(`Error fetching user by email: ${e}`);
    throw e;
  }
};

export const authenticateUser = async (email, password) => {
  try {
    const user = await findUserByEmail(email);

    if (!user) throw new Error('Invalid credentials');

    const match = await bcrypt.compare(password, user.password);

    if (!match) throw new Error('Invalid credentials');

    // remove password before returning
    const { password: _pwd, ...safeUser } = user;
    return safeUser;
  } catch (e) {
    logger.error(`Authentication error for ${email}: ${e}`);
    throw e;
  }
};
