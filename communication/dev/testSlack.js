async function main() {
  const token = process.env.SLACK_BOT_TOKEN;

  if (!token) {
    throw new Error('Falta SLACK_BOT_TOKEN en .env');
  }

  const response = await fetch(
    'https://slack.com/api/api.test',
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    }
  );

  const result = await response.json();

  console.log(result);
}

main().catch((error) => {
  console.error('Slack test error:');
  console.error(error);
  process.exitCode = 1;
});