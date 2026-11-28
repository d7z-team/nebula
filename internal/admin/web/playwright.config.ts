import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './tests',
  timeout: 60_000,
  use: { actionTimeout: 12_000, launchOptions: { executablePath: process.env.CHROME_BIN } }
})
