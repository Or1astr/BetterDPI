// Rankings use plain names. Evidence remains available in the expandable detail.
const assert = require('node:assert/strict');
const {translator, setup, base, text} = require('./test_ui_helpers.cjs');

for (const locale of ['en', 'zh-Hans', 'zh-Hant']) {
 const _ = translator(locale);
 const data = {...base(), total:{download:600,upload:400,flows:12}, app_count:35,
  classification_coverage:{
   application:{download:300,upload:100,flows:4},
   domain:{download:100,upload:200,flows:3},
   protocol:{download:150,upload:100,flows:3},
   unknown:{download:50,upload:0,flows:2}
  }, applications:[
   {id:'organization:tencent',name:'Tencent',name_i18n:'Tencent',source_type:'organization',download:0,upload:0,
    classification_evidence:[{reason:'organization'}]},
   {id:'protocol:tls',name:'TLS / encrypted traffic',name_i18n:'TLS / encrypted traffic',source_type:'protocol',download:150,upload:100,
    classification_evidence:[{reason:'protocol',protocol:'TLSv1.3',category:'tls',application_identified:false}]},
   {id:'infrastructure:aws',name:'AWS',source_type:'infrastructure',download:100,upload:200,
    classification_evidence:[{reason:'infrastructure',matched_domain:'cloudfront.net',rule_type:'suffix',source_name:'DLC'}]}
  ]};
 const ui = setup(data, {}, {locale});
 assert.equal(ui.root.querySelector('#ns-identification'),null);
 assert.equal(ui.root.querySelector('.ns-coverage'),null);
 const names = ui.root.querySelectorAll('.ns-app-label').map(text);
 assert.deepEqual(names,[_('Tencent'),_('TLS / encrypted traffic'),'AWS']);
 assert.equal(ui.root.querySelector('.ns-classification'),null);
 ui.view.expandedApps=new Set(data.applications.map(a=>a.id));
 ui.view.paint();
 const rendered = text(ui.root.querySelector('#ns-content'));
 assert(rendered.includes(_('Observed protocol: %s').format('TLSv1.3')));
 assert(rendered.includes(_('The domain identifies a shared hosting or CDN provider, not a specific application.')));
 assert(rendered.includes('cloudfront.net'));
}
console.log('Plain application names with evidence in details OK');
