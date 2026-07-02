
# webclient 自定义修改与编译流程说明

## 编译
    1.已经将生产环境下的所有文件都放在 flutter/web/  目录下了，必须有这个，然后才可以在flutter 目录下 flutter build web --release  编译出web端产物；
    2.编译出web 端的文件在 flutter/build/web/ 目录下，然后只需要 将 main.dart.js + 额外 assets/ 整个目录    替换到flutter/web/目录下；
    3.替换logo 将自定义的logo替换到 wflutter/web//icons/  和flutter/web//favicon.svg  即可
    4.修改自定义加载页面 ：修改 flutter/web/index.html 的390行代码开始

## 最后部署
    将整个 flutter/web/下的所有文件替换到前端包文件里面的 dist/puplic/webclient2/  下的所有文件

## 流程说明
    整体结构如下：

![img.png](img.png)
![img_1.png](img_1.png)

    详细流程解释

![img_2.png](img_2.png)
![img_3.png](img_3.png)
![img_4.png](img_4.png)
![img_5.png](img_5.png)
![img_6.png](img_6.png)
![img_7.png](img_7.png)
![img_8.png](img_8.png)
![img_9.png](img_9.png)