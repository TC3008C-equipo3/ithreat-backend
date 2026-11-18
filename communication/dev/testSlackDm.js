async function slackRequest(method, body) {
  const token = process.env.SLACK_BOT_TOKEN;

  if (!token) {
    throw new Error('Falta SLACK_BOT_TOKEN en .env');
  }

  const response = await fetch(
    `https://slack.com/api/${method}`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json; charset=utf-8',
      },
      body: JSON.stringify(body),
    }
  );

  const result = await response.json();

  if (!result.ok) {
    throw new Error(
      `${method} falló: ${result.error}`
    );
  }

  return result;
}


async function main() {
  const userId = process.env.SLACK_TEST_USER_ID;

  if (!userId) {
    throw new Error(
      'Falta SLACK_TEST_USER_ID en .env'
    );
  }

  console.log('Abriendo DM con usuario de prueba...');

  const conversation = await slackRequest(
    'conversations.open',
    {
      users: userId,
    }
  );

  const channelId = conversation.channel.id;

  console.log('DM abierto correctamente.');

  const message = await slackRequest(
    'chat.postMessage',
    {
      channel: channelId,
      text:
        '🚨 *Prueba de Ithreat AI Agent*\n\n' +
        'El agente ya puede enviar mensajes directos desde Node.js.',
    }
  );

  console.log('✅ Mensaje enviado correctamente.');
  console.log(`Timestamp: ${message.ts}`);
}


main().catch((error) => {
  console.error('\nSlack DM test error:');
  console.error(error.message);
  process.exitCode = 1;
});