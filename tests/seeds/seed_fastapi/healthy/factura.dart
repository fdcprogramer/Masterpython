class Factura {
  final String totalPrice;
  final String? customerNote;
  Factura(this.totalPrice, this.customerNote);
  factory Factura.fromJson(Map<String, dynamic> json) =>
      Factura(json['total_price'], json['customer_note']);
  Future<void> cargar(dynamic dio) async {
    await dio.get('/facturas/42');
  }
}
