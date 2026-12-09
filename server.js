/********************************************************************************
* WEB322 - Assignment 03
*
* I declare that this assignment is my own work in accordance with Seneca's
* Academic Integrity Policy:
*
* https://www.senecapolytechnic.ca/about/policies/academic-integrity-policy.html
*
* Name: Alexander Student ID: 190433235 Date: 2026/12/05
*
********************************************************************************/
const bcrypt = require("bcryptjs");
const clientSessions = require("client-sessions");
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const path = require("path");
const { Sequelize, DataTypes } = require("sequelize");

const app = express();
const HTTP_PORT = 8080;
const SESSION_DURATION = 30 * 60 * 1000;
const mongoUri = process.env.MONGODB_URI || process.env.MONGO_URI;
const sequelize = process.env.PG_URI
  ? new Sequelize(process.env.PG_URI, {
      dialect: "postgres",
      dialectOptions: { ssl: { rejectUnauthorized: false } },
      logging: false,
    })
  : new Sequelize(process.env.PGDATABASE, process.env.PGUSER, process.env.PGPASSWORD, {
      host: process.env.PGHOST,
      port: Number(process.env.PGPORT) || 5432,
      dialect: "postgres",
      dialectOptions: { ssl: { rejectUnauthorized: false } },
      logging: false,
    });

const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true, select: false },
  createdAt: { type: Date, default: Date.now },
});
const User = mongoose.model("user", userSchema);

const Task = sequelize.define("Task", {
  title: { type: DataTypes.STRING, allowNull: false },
  description: { type: DataTypes.TEXT, allowNull: true },
  dueDate: { type: DataTypes.DATE, allowNull: true },
  status: {
    type: DataTypes.STRING,
    allowNull: false,
    defaultValue: "pending",
    validate: { isIn: [["pending", "completed"]] },
  },
  userId: { type: DataTypes.STRING, allowNull: false },
});

let initializationPromise;
function initializeDataStores() {
  if (!initializationPromise) {
    initializationPromise = (async () => {
      if (!mongoUri || !process.env.SESSION_SECRET) {
        throw new Error("Missing required MongoDB URI or session secret environment variable.");
      }
      await Promise.all([
        mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 10000 }),
        sequelize.authenticate(),
      ]);
      await sequelize.sync();
    })().catch((error) => {
      initializationPromise = undefined;
      throw error;
    });
  }
  return initializationPromise;
}

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));
app.use(
  clientSessions({
    cookieName: "session",
    secret: process.env.SESSION_SECRET,
    duration: SESSION_DURATION,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
    },
  })
);

app.use(async (req, res, next) => {
  try {
    await initializeDataStores();
    return next();
  } catch (error) {
    return next(error);
  }
});

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function parseDueDate(value) {
  if (!value) return null;
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return undefined;
  const date = new Date(`${value}T00:00:00.000Z`);
  if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) return undefined;
  return date;
}

function taskDateInputValue(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toISOString().slice(0, 10);
}

function renderNotFound(res) {
  return res.status(404).render("error", { message: "The requested page or task was not found." });
}

async function requireAuthentication(req, res, next) {
  if (!req.session.userId) return res.redirect("/login");
  try {
    const user = await User.findById(req.session.userId);
    if (!user) {
      req.session.reset();
      return res.redirect("/login");
    }
    req.currentUser = user;
    return next();
  } catch (error) {
    return next(error);
  }
}

async function findOwnedTask(id, userId) {
  const taskId = Number(id);
  if (!Number.isSafeInteger(taskId) || taskId < 1) return null;
  return Task.findOne({ where: { id: taskId, userId } });
}

app.get("/", (req, res) => {
  res.render("home");
});

app.get("/register", (req, res) => {
  res.render("register", { error: null, username: "", email: "" });
});

app.post("/register", async (req, res, next) => {
  const username = typeof req.body.username === "string" ? req.body.username.trim() : "";
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";

  if (!username || username.length > 40 || !isValidEmail(email) || password.length < 8) {
    return res.status(400).render("register", {
      error: "Enter a username (up to 40 characters), a valid email, and a password of at least 8 characters.",
      username,
      email,
    });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({ username, email, password: passwordHash });
    req.session.reset();
    req.session.userId = user.id;
    return res.redirect("/dashboard");
  } catch (error) {
    if (error.code === 11000) {
      const duplicateField = Object.keys(error.keyPattern || {})[0];
      const message = duplicateField === "username"
        ? "That username is already in use."
        : "That email is already registered.";
      return res.status(409).render("register", { error: message, username, email });
    }
    if (error.name === "ValidationError") {
      return res.status(400).render("register", {
        error: "Please check your registration details and try again.",
        username,
        email,
      });
    }
    return next(error);
  }
});

app.get("/login", (req, res) => {
  res.render("login", { error: null, username: "" });
});

app.post("/login", async (req, res, next) => {
  const username = typeof req.body.username === "string" ? req.body.username.trim() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!username || !password) {
    return res.status(400).render("login", {
      error: "Enter your username or email and password.",
      username,
    });
  }

  try {
    const user = await User.findOne({
      $or: [{ username }, { email: username.toLowerCase() }],
    }).select("+password");
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).render("login", {
        error: "The username/email or password is incorrect.",
        username,
      });
    }
    req.session.reset();
    req.session.userId = user.id;
    return res.redirect("/dashboard");
  } catch (error) {
    return next(error);
  }
});

app.get("/logout", (req, res) => {
  req.session.reset();
  res.redirect("/login");
});

app.get("/dashboard", requireAuthentication, async (req, res, next) => {
  try {
    const [totalTasks, completedTasks] = await Promise.all([
      Task.count({ where: { userId: req.currentUser.id } }),
      Task.count({ where: { userId: req.currentUser.id, status: "completed" } }),
    ]);
    return res.render("dashboard", {
      user: req.currentUser,
      totalTasks,
      completedTasks,
      pendingTasks: totalTasks - completedTasks,
    });
  } catch (error) {
    return next(error);
  }
});

app.get("/tasks", requireAuthentication, async (req, res, next) => {
  try {
    const tasks = await Task.findAll({
      where: { userId: req.currentUser.id },
      order: [["dueDate", "ASC"], ["createdAt", "DESC"]],
    });
    return res.render("tasks", { user: req.currentUser, tasks });
  } catch (error) {
    return next(error);
  }
});

app.get("/tasks/add", requireAuthentication, (req, res) => {
  res.render("task-form", {
    user: req.currentUser,
    heading: "Add task",
    action: "/tasks/add",
    error: null,
    task: { title: "", description: "", dueDateValue: "", status: "pending" },
    isEdit: false,
  });
});

app.post("/tasks/add", requireAuthentication, async (req, res, next) => {
  const title = typeof req.body.title === "string" ? req.body.title.trim() : "";
  const description = typeof req.body.description === "string" ? req.body.description.trim() : "";
  const dueDate = parseDueDate(req.body.dueDate);
  const task = { title, description, dueDateValue: req.body.dueDate || "", status: "pending" };

  if (!title || title.length > 255 || dueDate === undefined) {
    return res.status(400).render("task-form", {
      user: req.currentUser,
      heading: "Add task",
      action: "/tasks/add",
      error: "A title is required (up to 255 characters), and the due date must be valid.",
      task,
      isEdit: false,
    });
  }

  try {
    await Task.create({
      title,
      description: description || null,
      dueDate,
      userId: req.currentUser.id,
    });
    return res.redirect("/tasks");
  } catch (error) {
    return next(error);
  }
});

app.get("/tasks/edit/:id", requireAuthentication, async (req, res, next) => {
  try {
    const task = await findOwnedTask(req.params.id, req.currentUser.id);
    if (!task) return renderNotFound(res);
    return res.render("task-form", {
      user: req.currentUser,
      heading: "Edit task",
      action: `/tasks/edit/${task.id}`,
      error: null,
      task: {
        ...task.get({ plain: true }),
        dueDateValue: taskDateInputValue(task.dueDate),
      },
      isEdit: true,
    });
  } catch (error) {
    return next(error);
  }
});

app.post("/tasks/edit/:id", requireAuthentication, async (req, res, next) => {
  try {
    const existingTask = await findOwnedTask(req.params.id, req.currentUser.id);
    if (!existingTask) return renderNotFound(res);

    const title = typeof req.body.title === "string" ? req.body.title.trim() : "";
    const description = typeof req.body.description === "string" ? req.body.description.trim() : "";
    const dueDate = parseDueDate(req.body.dueDate);
    const status = req.body.status;
    const task = {
      title,
      description,
      dueDateValue: req.body.dueDate || "",
      status,
    };

    if (!title || title.length > 255 || dueDate === undefined || !["pending", "completed"].includes(status)) {
      return res.status(400).render("task-form", {
        user: req.currentUser,
        heading: "Edit task",
        action: `/tasks/edit/${existingTask.id}`,
        error: "Check the title, due date, and task status, then try again.",
        task,
        isEdit: true,
      });
    }

    await existingTask.update({
      title,
      description: description || null,
      dueDate,
      status,
    });
    return res.redirect("/tasks");
  } catch (error) {
    return next(error);
  }
});

app.post("/tasks/delete/:id", requireAuthentication, async (req, res, next) => {
  try {
    const task = await findOwnedTask(req.params.id, req.currentUser.id);
    if (!task) return renderNotFound(res);
    await task.destroy();
    return res.redirect("/tasks");
  } catch (error) {
    return next(error);
  }
});

app.post("/tasks/status/:id", requireAuthentication, async (req, res, next) => {
  try {
    const task = await findOwnedTask(req.params.id, req.currentUser.id);
    if (!task) return renderNotFound(res);
    if (!["pending", "completed"].includes(req.body.status)) {
      return res.status(400).render("error", { message: "Choose a valid task status." });
    }
    await task.update({ status: req.body.status });
    return res.redirect("/tasks");
  } catch (error) {
    return next(error);
  }
});

app.use((req, res) => renderNotFound(res));

app.use((error, req, res, next) => {
  console.error("Request failed:", error.name || "Error");
  if (res.headersSent) return next(error);
  return res.status(500).render("error", {
    message: "Something went wrong while processing your request. Please try again.",
  });
});

async function startServer() {
  await initializeDataStores();
  app.listen(HTTP_PORT, "127.0.0.1", () => {
    console.log(`Server listening on port ${HTTP_PORT}`);
  });
}

if (require.main === module) {
  startServer().catch((error) => {
    console.error("Application startup failed:", error.name || "Error");
    process.exitCode = 1;
  });
}

module.exports = app;
