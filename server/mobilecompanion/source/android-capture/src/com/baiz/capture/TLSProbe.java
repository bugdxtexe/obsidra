package com.baiz.capture;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONObject;

final class TLSProbe {
 static void check(int port,String nonce,Runnable done){
  new Thread(()->{
   boolean success=false;String detail="TLS probe failed";
   try {HttpsURLConnection connection=(HttpsURLConnection)new URL("https://127.0.0.1:"+port+"/baiz-trust/"+nonce).openConnection();connection.setConnectTimeout(5000);connection.setReadTimeout(5000);byte[] body=new byte[64];int length=connection.getInputStream().read(body);success=connection.getResponseCode()==200&&length>0&&nonce.equals(new String(body,0,length,StandardCharsets.UTF_8));detail=success?"Standard Android TLS accepted task CA":"Probe response did not match";connection.disconnect();}
   catch(Exception error){detail=error.getClass().getSimpleName();}
   try {Relay.event(new JSONObject().put("kind","tls_check").put("nonce",nonce).put("success",success).put("detail",detail));}catch(Exception ignored){}finally{done.run();}
  },"Baiz CA trust check").start();
 }
}
