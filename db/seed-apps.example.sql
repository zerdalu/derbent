INSERT INTO "apps"("id", "name", "description", "icon", "prod_url", "dev_url", "allow_signups", "allow_logins", "show_on_dashboard", "created_at", "updated_at")
VALUES
  (
    'example-app',
    'Example App',
    'Sample connected application',
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="10" y="10" width="44" height="44" rx="12" fill="none" stroke="currentColor" stroke-width="5"/><circle cx="32" cy="32" r="8" fill="currentColor"/></svg>',
    'https://app.example.com',
    'http://localhost:5173',
    1,
    1,
    1,
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
  );
