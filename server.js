const express = require('express');
const { PDFDocument } = require('pdf-lib');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;

// ==========================================
// CAPAS DE CIBERSEGURIDAD
// ==========================================

// 1. Helmet: Oculta cabeceras de Express y previene vulnerabilidades web comunes (XSS, Clickjacking)
app.use(helmet());

// 2. CORS Restringido (Ajustar en producción si se expone)
app.use(cors());

// 3. Limitador de Tamaño (Prevenir ataques de agotamiento de memoria)
// El Base64 de un PDF puede ser pesado, permitimos hasta 50MB, pero rechazamos si es mayor.
app.use(express.json({ limit: '50mb' }));

// 4. Rate Limiting (Previene ataques de denegación de servicio - DoS o fuerza bruta)
// Permite un máximo de 20 peticiones por minuto por cada IP.
const limiter = rateLimit({
    windowMs: 1 * 60 * 1000, // 1 minuto
    max: 20, 
    message: { error: 'Demasiadas peticiones desde esta IP. Intenta de nuevo en un minuto.' }
});
app.use(limiter);

// 5. Autenticación por API Key (Protege el endpoint contra consumo no autorizado)
// En producción, usa variables de entorno: process.env.API_KEY
const SECRET_API_KEY = process.env.API_KEY || "eime-super-secret-key-2026";

const requireApiKey = (req, res, next) => {
    const clientKey = req.headers['x-api-key'] || req.query.apiKey;
    if (!clientKey || clientKey !== SECRET_API_KEY) {
        console.warn(`[!] Intento de acceso bloqueado. API Key inválida o ausente.`);
        return res.status(401).json({ error: 'Acceso Denegado. API Key inválida.' });
    }
    next();
};

// ==========================================
// ÚNICO ENDPOINT: POST /api/merge-pdfs
// ==========================================
// Protegido por el middleware requireApiKey
app.post('/api/merge-pdfs', requireApiKey, async (req, res) => {
    try {
        const { pdfs } = req.body;
        
        // 6. Validación Estricta de Entradas (Input Validation)
        if (!pdfs || !Array.isArray(pdfs) || pdfs.length < 2) {
            return res.status(400).json({ error: 'Formato inválido. Se requiere un array "pdfs" con al menos 2 cadenas Base64.' });
        }
        
        console.log(`[+] Petición autorizada. Fusionando ${pdfs.length} PDFs...`);
        const mergedPdf = await PDFDocument.create();

        for (let i = 0; i < pdfs.length; i++) {
            try {
                // Validación básica de que el string parezca base64 (opcional pero recomendada)
                if (typeof pdfs[i] !== 'string') throw new Error("El elemento no es una cadena de texto.");
                
                const currentPdfDoc = await PDFDocument.load(pdfs[i]);
                const copiedPages = await mergedPdf.copyPages(currentPdfDoc, currentPdfDoc.getPageIndices());
                copiedPages.forEach((page) => mergedPdf.addPage(page));
            } catch (err) {
                console.error(`[-] Error al procesar el PDF en la posición ${i}.`);
                return res.status(422).json({ error: `El archivo en la posición ${i} está corrupto o no es un PDF Base64 válido.` });
            }
        }

        const finalMergedPdfBase64 = await mergedPdf.saveAsBase64();
        console.log(`[✔] Fusión completada exitosamente.`);
        
        res.json({ success: true, mergedPdfBase64: finalMergedPdfBase64 });

    } catch (error) {
        console.error('[-] Error crítico del servidor:', error);
        res.status(500).json({ error: 'Error interno del servidor.' }); // No filtrar el error crudo al cliente por seguridad
    }
});

// ==========================================
// LEVANTAR SERVIDOR
// ==========================================
// app.listen(PORT, () => {
//     console.log(`=======================================================`);
//     console.log(`🔒 API PDF Merger SEGURO corriendo en el puerto ${PORT}`);
//     console.log(`🔑 API Key configurada: ${SECRET_API_KEY}`);
//     console.log(`=======================================================`);
// });

//para vercel
module.exports = app;