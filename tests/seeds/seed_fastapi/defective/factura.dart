class Factura {
  final double totalPrice;
  final String customerNote;
  Factura(this.totalPrice, this.customerNote);
  factory Factura.fromJson(Map<String, dynamic> json) =>
      Factura(json['totalPrice'], json['customerNote']);
  Future<void> cargar(dynamic dio) async {
    await dio.get('/facturas/no-existe/extra');
  }
}
