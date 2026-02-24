Process.enumerateModules({
  onMatch: function(module) {
    // 查找包含 'commonCrypto' 的模块名，不区分大小写
    if (module.name.toLowerCase().indexOf('commoncrypto') !== -1) {
      console.log('找到模块: ' + module.name);
      console.log('  基址: ' + module.base);
      console.log('  路径: ' + module.path);
    }
  },
  onComplete: function() {
    console.log('模块枚举完成');
  }
});
