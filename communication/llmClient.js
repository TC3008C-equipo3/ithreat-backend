const OLLAMA_URL =
  process.env.OLLAMA_URL || 'http://127.0.0.1:11434';

const OLLAMA_MODEL =
  process.env.OLLAMA_MODEL || 'llama3.2:3b';


const SYSTEM_PROMPT = `
Eres un agente de comunicación de vulnerabilidades de ciberseguridad.

Tu única función es redactar mensajes claros, profesionales,
breves y accionables usando exclusivamente la información
proporcionada.

Reglas obligatorias:
- No cambies el CVE.
- No cambies el nivel de riesgo.
- No cambies el SLA ni la fecha límite.
- No cambies el activo.
- No cambies Owner ni Custodian.
- No inventes vulnerabilidades.
- No inventes soluciones o remediaciones.
- No recalcules el riesgo.
- No agregues información técnica que no venga en los datos.
- Si un dato no está disponible, no lo inventes.
- Escribe en español.
- Mantén el mensaje conciso.
`;


async function generateMessage(data) {
  const response = await fetch(`${OLLAMA_URL}/api/chat`, {
    method: 'POST',

    headers: {
      'Content-Type': 'application/json',
    },

    body: JSON.stringify({
      model: OLLAMA_MODEL,

      stream: false,

      messages: [
        {
          role: 'system',
          content: SYSTEM_PROMPT,
        },
        {
          role: 'user',
          content: `
Redacta una comunicación de ciberseguridad utilizando
solamente estos datos:

${JSON.stringify(data, null, 2)}
          `,
        },
      ],

      options: {
        temperature: 0.2,
      },
    }),
  });


  if (!response.ok) {
    throw new Error(
      `Ollama error ${response.status}: ${response.statusText}`
    );
  }


  const result = await response.json();

  if (!result.message?.content) {
    throw new Error(
      'Ollama respondió sin contenido'
    );
  }

  return result.message.content.trim();
}


module.exports = {
  generateMessage,
};