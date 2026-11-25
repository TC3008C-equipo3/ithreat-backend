const SLACK_API = 'https://slack.com/api';

async function slackRequest(method, body) {
  const token = process.env.SLACK_BOT_TOKEN;

  if (!token) {
    throw new Error('Falta SLACK_BOT_TOKEN en .env');
  }

  const response = await fetch(
    `${SLACK_API}/${method}`,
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
      `Slack ${method} falló: ${result.error}`
    );
  }

  return result;
}


async function sendDirectMessage(userId, text) {
  if (!userId) {
    throw new Error(
      'No se recibió Slack user ID'
    );
  }

  const conversation = await slackRequest(
    'conversations.open',
    {
      users: userId,
    }
  );

  const channelId =
    conversation.channel.id;

  const result = await slackRequest(
    'chat.postMessage',
    {
      channel: channelId,
      text,
    }
  );

  return {
    channelId,
    timestamp: result.ts,
  };
}


module.exports = {
  sendDirectMessage,
};