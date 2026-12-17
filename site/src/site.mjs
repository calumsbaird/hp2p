// The deployment this site describes. A fork that runs its own instance changes these, and
// the page's text, code samples and links follow. (The binaries' defaults are set separately,
// at build time: .github/workflows/linux.yml.)
export const site = {
  worker: "https://hp2p.csbaird.com",
  installer: "https://dl.hp2p.csbaird.com/hp2p/install.sh",
  repo: "https://github.com/calumsbaird/hp2p",
};

// The top bar: one tab per page, the same on every page and every screen size. (Overview
// and Connection are two views of the app page; app.js switches between them in place.)
export const tabs = [
  { page: "home", href: "./", label: "Overview", view: "home" },
  { href: "./?view=connection", label: "Connection", view: "connection", id: "navConn" },
  { page: "docs", href: "docs.html", label: "Docs" },
  { page: "status", href: "status.html", label: "Status" },
];
