
/* =====================================
   MEEMA CALC SECRET VAULT
   Version 2.0 - Security Engine
===================================== */

const MeemaVault = (() => {
  const DB_NAME = "meema_secret_vault";
  const DB_VERSION = 2;

  let db = null;
  let masterKey = null;

  const encoder = new TextEncoder();

  function checkSecurity() {
    if (!window.isSecureContext || !crypto.subtle) {
      throw new Error("Secure HTTPS connection required.");
    }
  }

  function openDB() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);

      request.onupgradeneeded = () => {
        const database = request.result;

        if (!database.objectStoreNames.contains("files")) {
          database.createObjectStore("files", {
            keyPath: "id"
          });
        }

        if (!database.objectStoreNames.contains("settings")) {
          database.createObjectStore("settings", {
            keyPath: "id"
          });
        }
      };

      request.onsuccess = () => {
        db = request.result;
        resolve(db);
      };

      request.onerror = () => reject(request.error);
    });
  }

  async function deriveKey(pin, salt) {
    const material = await crypto.subtle.importKey(
      "raw",
      encoder.encode(pin),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: 600000,
        hash: "SHA-256"
      },
      material,
      {
        name: "AES-GCM",
        length: 256
      },
      false,
      ["encrypt", "decrypt"]
    );
  }

  function saveRecord(store, record) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).put(record);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
  }

  function readRecord(store, id) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readonly");
      const request = tx.objectStore(store).get(id);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  function getAllFiles() {
    return new Promise((resolve, reject) => {
      const tx = db.transaction("files", "readonly");
      const request = tx.objectStore("files").getAll();
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  function deleteRecord(store, id) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).delete(id);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
  }

  async function setup(pin) {
    checkSecurity();

    if (!/^\d{4}$/.test(pin)) {
      throw new Error("Enter exactly 4 digits.");
    }

    if (!db) await openDB();

    const existing = await readRecord("settings", "vault");

    if (existing) {
      throw new Error("Vault already exists. Unlock it instead.");
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const pinKey = await deriveKey(pin, salt);

    const rawMasterKey = crypto.getRandomValues(
      new Uint8Array(32)
    );

    masterKey = await crypto.subtle.importKey(
      "raw",
      rawMasterKey,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"]
    );

    const wrappedKey = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      pinKey,
      rawMasterKey
    );

    await saveRecord("settings", {
      id: "vault",
      salt: Array.from(salt),
      iv: Array.from(iv),
      wrappedKey
    });

    rawMasterKey.fill(0);

    return true;
  }

  async function unlock(pin) {
    checkSecurity();

    if (!/^\d{4}$/.test(pin)) {
      throw new Error("Enter your 4-digit PIN.");
    }

    if (!db) await openDB();

    const settings = await readRecord("settings", "vault");

    if (!settings) {
      throw new Error("Vault has not been created.");
    }

    const pinKey = await deriveKey(
      pin,
      new Uint8Array(settings.salt)
    );

    try {
      const raw = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: new Uint8Array(settings.iv)
        },
        pinKey,
        settings.wrappedKey
      );

      masterKey = await crypto.subtle.importKey(
        "raw",
        raw,
        { name: "AES-GCM" },
        false,
        ["encrypt", "decrypt"]
      );

      new Uint8Array(raw).fill(0);

      return true;
    } catch {
      throw new Error("Incorrect PIN.");
    }
  }

  function lock() {
    masterKey = null;
  }

  async function saveFile(file) {
    if (!masterKey) {
      throw new Error("Unlock the vault first.");
    }

    if (!file || !(
      file.type.startsWith("image/") ||
      file.type.startsWith("video/")
    )) {
      throw new Error("Only photos and videos are allowed.");
    }

    if (file.size > 50 * 1024 * 1024) {
      throw new Error("Maximum file size is 50MB.");
    }

    const iv = crypto.getRandomValues(new Uint8Array(12));

    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      masterKey,
      await file.arrayBuffer()
    );

    const id = crypto.randomUUID();

    await saveRecord("files", {
      id,
      name: file.name,
      type: file.type,
      size: file.size,
      iv: Array.from(iv),
      encrypted,
      createdAt: Date.now()
    });

    return id;
  }

  async function getFiles() {
    if (!masterKey) {
      throw new Error("Unlock the vault first.");
    }

    const files = await getAllFiles();

    return files.map(file => ({
      id: file.id,
      name: file.name,
      type: file.type,
      size: file.size,
      createdAt: file.createdAt
    }));
  }

  async function openFile(id) {
    if (!masterKey) {
      throw new Error("Unlock the vault first.");
    }

    const file = await readRecord("files", id);

    if (!file) {
      throw new Error("File not found.");
    }

    const decrypted = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: new Uint8Array(file.iv)
      },
      masterKey,
      file.encrypted
    );

    return new Blob([decrypted], {
      type: file.type
    });
  }

  async function deleteFile(id) {
    if (!masterKey) {
      throw new Error("Unlock the vault first.");
    }

    await deleteRecord("files", id);
  }

  async function changePIN(oldPIN, newPIN) {
    if (!/^\d{4}$/.test(newPIN)) {
      throw new Error("New PIN must contain 4 digits.");
    }

    await unlock(oldPIN);

    const settings = await readRecord("settings", "vault");

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const raw = await crypto.subtle.exportKey("raw", masterKey);
    const newPinKey = await deriveKey(newPIN, salt);

    const wrappedKey = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      newPinKey,
      raw
    );

    await saveRecord("settings", {
      id: "vault",
      salt: Array.from(salt),
      iv: Array.from(iv),
      wrappedKey
    });
  }

  async function status() {
    if (!db) await openDB();
    return !!(await readRecord("settings", "vault"));
  }

  return {
    setup,
    unlock,
    lock,
    saveFile,
    getFiles,
    openFile,
    deleteFile,
    changePIN,
    status,
    openDB
  };
})();
