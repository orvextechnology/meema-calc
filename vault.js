
/* MEEMAISION CALCULATOR — SECRET VAULT SECURITY ENGINE */

const MeemaVault = (() => {
  "use strict";

  const DB_NAME = "meema_secret_vault";
  const DB_VERSION = 3;
  const PBKDF2_ITERATIONS = 600000;

  let db = null;
  let masterKey = null;
  let masterKeyBytes = null;

  const MAX_FAILED_ATTEMPTS = 5;
  const BASE_LOCK_TIME = 30000;
  const MAX_LOCK_TIME = 300000;

  function checkPIN(pin) {
    if (!/^\d{4}$/.test(String(pin))) {
      throw new Error("PIN must contain exactly 4 digits.");
    }
  }

  function makeId() {
    if (crypto.randomUUID) return crypto.randomUUID();
    return Date.now().toString(36) +
      Math.random().toString(36).slice(2);
  }

  function openDB() {
    if (db) return Promise.resolve(db);

    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);

      request.onupgradeneeded = () => {
        const database = request.result;

        if (!database.objectStoreNames.contains("files")) {
          database.createObjectStore("files", { keyPath: "id" });
        }

        if (!database.objectStoreNames.contains("settings")) {
          database.createObjectStore("settings", { keyPath: "id" });
        }
      };

      request.onsuccess = () => {
        db = request.result;
        db.onclose = () => { db = null; };
        resolve(db);
      };

      request.onerror = () => reject(request.error);
    });
  }

  async function getRecord(storeName, id) {
    const database = await openDB();

    return new Promise((resolve, reject) => {
      const transaction = database.transaction(storeName, "readonly");
      const request = transaction.objectStore(storeName).get(id);

      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error);
    });
  }

  async function putRecord(storeName, record) {
    const database = await openDB();

    return new Promise((resolve, reject) => {
      const transaction = database.transaction(storeName, "readwrite");

      transaction.objectStore(storeName).put(record);

      transaction.oncomplete = () => resolve(true);
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error);
    });
  }

  async function deleteRecord(storeName, id) {
    const database = await openDB();

    return new Promise((resolve, reject) => {
      const transaction = database.transaction(storeName, "readwrite");

      transaction.objectStore(storeName).delete(id);

      transaction.oncomplete = () => resolve(true);
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error);
    });
  }

  async function getAllRecords(storeName) {
    const database = await openDB();

    return new Promise((resolve, reject) => {
      const transaction = database.transaction(storeName, "readonly");
      const request = transaction.objectStore(storeName).getAll();

      request.onsuccess = () => resolve(request.result || []);
      request.onerror = () => reject(request.error);
    });
  }

  async function derivePINKey(pin, salt) {
    const material = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(pin),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: PBKDF2_ITERATIONS,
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

  async function deriveRecoveryKey(key, salt) {
    const material = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(key),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: PBKDF2_ITERATIONS,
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

  async function importMasterKey(bytes) {
    return crypto.subtle.importKey(
      "raw",
      bytes,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"]
    );
  }

  function clearMasterKey() {
    if (masterKeyBytes) masterKeyBytes.fill(0);

    masterKeyBytes = null;
    masterKey = null;
  }

  function lock() {
    clearMasterKey();
    return true;
  }

  /* CREATE VAULT */

  async function setup(pin) {
    checkPIN(pin);

    if (!crypto.subtle) {
      throw new Error("Secure encryption is unavailable in this browser.");
    }

    const existing = await getRecord("settings", "main");

    if (existing) {
      throw new Error("A vault already exists. Please unlock it.");
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const wrapIV = crypto.getRandomValues(new Uint8Array(12));
    const rawBytes = crypto.getRandomValues(new Uint8Array(32));

    try {
      const wrappingKey = await derivePINKey(pin, salt);

      const wrappedKey = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: wrapIV },
        wrappingKey,
        rawBytes
      );

      await putRecord("settings", {
        id: "main",
        salt,
        wrapIV,
        wrappedKey,
        iterations: PBKDF2_ITERATIONS,
        failedAttempts: 0,
        lockedUntil: 0
      });

      masterKeyBytes = new Uint8Array(rawBytes);
      masterKey = await importMasterKey(masterKeyBytes);

      return true;
    } finally {
      rawBytes.fill(0);
    }
  }

  /* UNLOCK VAULT */

  async function unlock(pin) {
    checkPIN(pin);

    const settings = await getRecord("settings", "main");

    if (!settings) {
      throw new Error("No vault PIN has been created yet.");
    }

    const attempts = Number(settings.failedAttempts) || 0;
    const blockedUntil = Number(settings.lockedUntil) || 0;

    if (Date.now() < blockedUntil) {
      const seconds = Math.ceil((blockedUntil - Date.now()) / 1000);
      throw new Error(
        "Too many attempts. Try again in " + seconds + " seconds."
      );
    }

    let rawBytes;

    try {
      const wrappingKey = await derivePINKey(pin, settings.salt);

      rawBytes = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: settings.wrapIV
        },
        wrappingKey,
        settings.wrappedKey
      );

      const newMasterBytes = new Uint8Array(rawBytes);
      const newMasterKey = await importMasterKey(newMasterBytes);

      clearMasterKey();

      masterKeyBytes = newMasterBytes;
      masterKey = newMasterKey;

      await putRecord("settings", {
        ...settings,
        failedAttempts: 0,
        lockedUntil: 0
      });

      return true;

    } catch (error) {
      const newAttempts = attempts + 1;

      const delay = newAttempts >= MAX_FAILED_ATTEMPTS
        ? Math.min(
            BASE_LOCK_TIME *
              Math.pow(2, newAttempts - MAX_FAILED_ATTEMPTS),
            MAX_LOCK_TIME
          )
        : 0;

      const newLockedUntil = delay ? Date.now() + delay : 0;

      await putRecord("settings", {
        ...settings,
        failedAttempts: newAttempts,
        lockedUntil: newLockedUntil
      });

      throw new Error(
        delay
          ? "Too many incorrect PIN attempts. Vault temporarily locked."
          : "Incorrect PIN. Please try again."
      );
    } finally {
      if (rawBytes) new Uint8Array(rawBytes).fill(0);
    }
  }

  /* RECOVERY KEY */

  async function createRecoveryKey() {
    if (!masterKey || !masterKeyBytes) {
      throw new Error("Unlock your vault first.");
    }

    const settings = await getRecord("settings", "main");

    if (!settings) {
      throw new Error("Vault settings not found.");
    }

    if (settings.recoveryWrappedKey) {
      throw new Error("A recovery key already exists.");
    }

    const randomBytes = crypto.getRandomValues(new Uint8Array(32));
    const recoveryKey = Array.from(randomBytes)
      .map(b => b.toString(16).padStart(2, "0"))
      .join("")
      .toUpperCase();

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    try {
      const key = await deriveRecoveryKey(recoveryKey, salt);

      const encrypted = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        masterKeyBytes
      );

      await putRecord("settings", {
        ...settings,
        recoverySalt: salt,
        recoveryIV: iv,
        recoveryWrappedKey: encrypted
      });

      return recoveryKey;
    } finally {
      randomBytes.fill(0);
    }
  }

  async function recoverPIN(recoveryKey, newPIN) {
    checkPIN(newPIN);

    const settings = await getRecord("settings", "main");

    if (!settings || !settings.recoveryWrappedKey) {
      throw new Error("No recovery key has been registered.");
    }

    const cleanKey = String(recoveryKey)
      .replace(/\s/g, "")
      .toUpperCase();

    if (!/^[A-F0-9]{64}$/.test(cleanKey)) {
      throw new Error("Invalid recovery key.");
    }

    let recoveredBytes;

    try {
      const recoveryWrappingKey = await deriveRecoveryKey(
        cleanKey,
        settings.recoverySalt
      );

      recoveredBytes = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: settings.recoveryIV
          },
          recoveryWrappingKey,
          settings.recoveryWrappedKey
        )
      );
    } catch {
      throw new Error("Incorrect recovery key.");
    }

    try {
      const newSalt = crypto.getRandomValues(new Uint8Array(16));
      const newIV = crypto.getRandomValues(new Uint8Array(12));

      const newWrappingKey = await derivePINKey(newPIN, newSalt);

      const newWrappedKey = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: newIV },
        newWrappingKey,
        recoveredBytes
      );

      await putRecord("settings", {
        ...settings,
        salt: newSalt,
        wrapIV: newIV,
        wrappedKey: newWrappedKey,
        failedAttempts: 0,
        lockedUntil: 0,
        iterations: PBKDF2_ITERATIONS
      });

      clearMasterKey();

      masterKeyBytes = recoveredBytes;
      masterKey = await importMasterKey(masterKeyBytes);

      recoveredBytes = null;
      return true;

    } finally {
      if (recoveredBytes) recoveredBytes.fill(0);
    }
  }

  /* CHANGE PIN — PRESERVE RECOVERY KEY */

  async function changePIN(oldPIN, newPIN) {
    checkPIN(oldPIN);
    checkPIN(newPIN);

    if (!masterKey || !masterKeyBytes) {
      throw new Error("Unlock the vault first.");
    }

    const settings = await getRecord("settings", "main");

    if (!settings) {
      throw new Error("Vault settings could not be found.");
    }

    const oldWrappingKey = await derivePINKey(oldPIN, settings.salt);

    let oldBytes;

    try {
      oldBytes = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: settings.wrapIV },
          oldWrappingKey,
          settings.wrappedKey
        )
      );
    } catch {
      throw new Error("Your current PIN is incorrect.");
    }

    try {
      if (!bytesMatch(oldBytes, masterKeyBytes)) {
        throw new Error("PIN verification failed.");
      }

      const newSalt = crypto.getRandomValues(new Uint8Array(16));
      const newIV = crypto.getRandomValues(new Uint8Array(12));
      const newWrappingKey = await derivePINKey(newPIN, newSalt);

      const newWrappedKey = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: newIV },
        newWrappingKey,
        masterKeyBytes
      );

      await putRecord("settings", {
        ...settings,
        salt: newSalt,
        wrapIV: newIV,
        wrappedKey: newWrappedKey,
        failedAttempts: 0,
        lockedUntil: 0,
        iterations: PBKDF2_ITERATIONS
      });

      return true;
    } finally {
      oldBytes.fill(0);
    }
  }

  function bytesMatch(a, b) {
    if (a.length !== b.length) return false;

    let difference = 0;

    for (let i = 0; i < a.length; i++) {
      difference |= a[i] ^ b[i];
    }

    return difference === 0;
  }

  /* ENCRYPT AND SAVE FILE */

  async function saveFile(file) {
    if (!masterKey) {
      throw new Error("Unlock the vault first.");
    }

    if (!file) {
      throw new Error("No file was selected.");
    }

    if (
      !file.type.startsWith("image/") &&
      !file.type.startsWith("video/")
    ) {
      throw new Error("Only photo and video files are supported.");
    }

    const fileBytes = await file.arrayBuffer();
    const iv = crypto.getRandomValues(new Uint8Array(12));

    try {
      const encryptedData = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        masterKey,
        fileBytes
      );

      const record = {
        id: makeId(),
        name: file.name,
        type: file.type,
        size: file.size,
        iv,
        encryptedData,
        createdAt: Date.now()
      };

      await putRecord("files", record);

      return {
        id: record.id,
        name: record.name,
        type: record.type,
        size: record.size,
        createdAt: record.createdAt
      };
    } finally {
      new Uint8Array(fileBytes).fill(0);
    }
  }

  /* LIST FILES */

  async function getFiles() {
    if (!masterKey) {
      throw new Error("Unlock the vault first.");
    }

    const records = await getAllRecords("files");

    return records
      .map(file => ({
        id: file.id,
        name: file.name,
        type: file.type,
        size: file.size,
        createdAt: file.createdAt
      }))
      .sort((a, b) => b.createdAt - a.createdAt);
  }

  /* OPEN / RESTORE FILE DATA */

  async function openFile(id) {
    if (!masterKey) {
      throw new Error("Unlock the vault first.");
    }

    const file = await getRecord("files", id);

    if (!file) {
      throw new Error("File not found.");
    }

    const decryptedData = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: file.iv },
      masterKey,
      file.encryptedData
    );

    return new Blob([decryptedData], { type: file.type });
  }

  async function deleteFile(id) {
    if (!masterKey) {
      throw new Error("Unlock the vault first.");
    }

    await deleteRecord("files", id);
    return true;
  }

  async function status() {
    const settings = await getRecord("settings", "main");

    return {
      configured: !!settings,
      unlocked: !!masterKey
    };
  }

  return {
    setup,
    unlock,
    createRecoveryKey,
    recoverPIN,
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
