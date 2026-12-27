try {
  const theme = localStorage.getItem("derbent-theme");
  if (theme === "light" || theme === "dark") {
    document.documentElement.dataset.theme = theme;
  }
} catch {
  // Ignore storage access errors in restricted browsing contexts
}
