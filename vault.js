
/* =====================================
   MEEMA CALC - SECRET VAULT
   Encrypted Photo & Video Storage
===================================== */

const MeemaVault = (() => {
  const DB_NAME = "meema_secret_vault";
  const DB_VERSION = 1;
  const STORE = "private_files";

  let db;

  function openDB() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);

      request.onupgradeneeded = () => {
        const database = request.result;

        if (!database.objectStoreNames.contains(STORE)) {
          database.createObjectStore(STORE, {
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

  async function getKey(pin, salt) {
    const encoder = new TextEncoder();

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

  async function saveFile(file, pin) {
    if (!db) await openDB();

    if (!/^\d{4}$/.test(pin)) {
      throw new Error("PIN must contain 4 digits.");
    }

    if (!file || !["image/", "video/"].some(type =>
      file.type.startsWith(type)
    )) {
      throw new Error("Only photos and videos are supported.");
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await getKey(pin, salt);

    const buffer = await file.arrayBuffer();

    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      buffer
    );

    const record = {
      id: crypto.randomUUID(),
      name: file.name,
      type: file.type,
      size: file.size,
      salt: Array.from(salt),
      iv: Array.from(iv),
      encrypted
    };

    return new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE, "readwrite");

      transaction.objectStore(STORE).add(record);

      transaction.oncomplete = () => resolve(record.id);
      transaction.onerror = () => reject(transaction.error);
    });
  }

  async function getFiles() {
    if (!db) await openDB();

    return new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE, "readonly");
      const request = transaction.objectStore(STORE).getAll();

      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  async function openFile(id, pin) {
    if (!db) await openDB();

    const files = await getFiles();
    const record = files.find(file => file.id === id);

    if (!record) throw new Error("File not found.");

    const key = await getKey(
      pin,
      new Uint8Array(record.salt)
    );

    const decrypted = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: new Uint8Array(record.iv)
      },
      key,
      record.encrypted
    );

    return new Blob([decrypted], {
      type: record.type
    });
  }

  async function deleteFile(id) {
    if (!db) await openDB();

    return new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE, "readwrite");

      transaction.objectStore(STORE).delete(id);

      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error);
    });
  }

  return {
    openDB,
    saveFile,
    getFiles,
    openFile,
    deleteFile
  };
})();
