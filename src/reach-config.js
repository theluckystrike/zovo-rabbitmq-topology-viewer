'use strict';
module.exports = {
  prefix: 'zovoRabbitmq',
  triesKey: 'zovoRabbitmq.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditRabbitTopology', title: 'Audit RabbitMQ topology and security', command: 'zovoRabbitmq.auditRabbitTopology' },
    { id: 'diffRabbitTopology', title: 'Compare two RabbitMQ configs', command: 'zovoRabbitmq.diffRabbitTopology' },
    { id: 'exportRabbitInventory', title: 'Export RabbitMQ topology inventory', command: 'zovoRabbitmq.exportRabbitInventory' },
  ],
};
