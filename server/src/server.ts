import { config } from './config';
import { connectDatabase } from './db';
import { initializeStorage } from './services/storage';
import app from './app';

async function start() {
  await connectDatabase();
  await initializeStorage();
  app.listen(config.port, () => console.log(`LexVault API listening on :${config.port}`));
}

start().catch(error => {
  console.error('Failed to start LexVault:', error);
  process.exit(1);
});
